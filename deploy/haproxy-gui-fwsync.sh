#!/bin/bash
# haproxy-gui-fwsync.sh — drop the addresses on HAProxy's blocklist at the
# operating-system firewall (firewalld), so a scanner is stopped before it
# reaches HAProxy. Run as root, by hand or from cron. It is NOT in the
# service's sudoers file: the web process never touches the firewall.
#
#   haproxy-gui-fwsync            dry run: print the plan, change nothing
#   haproxy-gui-fwsync --apply    make the ipsets match the plan
#   haproxy-gui-fwsync --remove   take the ipsets and the drop rule away again
#   --force                       allow removing more than $MAX_REMOVE entries at once
#
# Which addresses may be dropped is decided by "haproxy-gui fwplan": it never
# includes anything on allowlist_ip.lst or admin_allow.lst (in either
# direction, so a blocked subnet that holds an allowed address is refused
# too), Cloudflare, private/reserved space, or prefixes wider than /16 (IPv4)
# and /32 (IPv6).
#
# The drop is two firewalld ipsets (gui_block4, gui_block6) attached to the
# "drop" zone as sources. Existing rules, including hand-added rich rules, are
# left alone.
set -euo pipefail

BIN="${BIN:-/usr/local/bin/haproxy-gui}"
ZONE=drop
SET4=gui_block4
SET6=gui_block6
MAX_REMOVE="${MAX_REMOVE:-200}"

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

mode=plan
force=0
for arg in "$@"; do
  case "$arg" in
    --apply)  mode=apply ;;
    --remove) mode=remove ;;
    --force)  force=1 ;;
    -h|--help) usage 0 ;;
    *) usage 2 >&2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "$BIN not found or not executable" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# --- the plan --------------------------------------------------------------
# fwplan fails (non-zero) if the blocklist cannot be read; set -e then stops
# the script, so an unreadable list is never taken for "nothing is blocked".
if ! "$BIN" fwplan > "$work/plan" 2> "$work/skipped"; then
  cat "$work/skipped" >&2
  echo "fwplan failed; firewall left untouched" >&2
  exit 1
fi
awk '$1=="v4"{print $2}' "$work/plan" | sort -u > "$work/new4"
awk '$1=="v6"{print $2}' "$work/plan" | sort -u > "$work/new6"

echo "plan: $(wc -l < "$work/new4") IPv4 and $(wc -l < "$work/new6") IPv6 entries to drop"
if [ -s "$work/skipped" ]; then
  echo "left out ($(wc -l < "$work/skipped") entries; reason after the address):"
  sed 's/^skip /  /' "$work/skipped" | head -40
fi

# --- firewalld helpers ------------------------------------------------------
fw() { firewall-cmd "$@"; }

need_firewalld() {
  command -v firewall-cmd >/dev/null || { echo "firewall-cmd not found" >&2; exit 1; }
  [ "$(fw --state 2>/dev/null)" = running ] || { echo "firewalld is not running" >&2; exit 1; }
}

# A reload throws away everything that exists only at runtime. Refuse to
# reload while the runtime rich rules differ from the permanent ones: those
# are rules someone added by hand and would be lost.
guard_reload() {
  local rt perm
  rt=$(fw --list-rich-rules | wc -l)
  perm=$(fw --permanent --list-rich-rules | wc -l)
  if [ "$rt" -ne "$perm" ]; then
    echo "refusing to reload firewalld: $rt runtime rich rules but $perm permanent." >&2
    echo "A reload would delete $((rt > perm ? rt - perm : 0)) runtime-only rules. Save them first:" >&2
    echo "  firewall-cmd --runtime-to-permanent" >&2
    exit 1
  fi
}

# Not "... | grep -q": under pipefail grep exiting early can fail the pipe.
has_set() {
  local sets
  sets=" $(fw --permanent --get-ipsets) "
  case "$sets" in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# --- dry run ----------------------------------------------------------------
if [ "$mode" = plan ]; then
  if command -v firewall-cmd >/dev/null && [ "$(fw --state 2>/dev/null)" = running ]; then
    for pair in "$SET4:new4" "$SET6:new6"; do
      set=${pair%%:*}; f=$work/${pair##*:}
      if has_set "$set"; then
        fw --ipset="$set" --get-entries | tr ' ' '\n' | sed '/^$/d' | sort -u > "$work/cur"
        echo "$set: $(comm -13 "$work/cur" "$f" | wc -l) to add, $(comm -23 "$work/cur" "$f" | wc -l) to remove"
      else
        echo "$set: not created yet (--apply creates it)"
      fi
    done
  fi
  echo "dry run: nothing changed. Use --apply to make the firewall match."
  exit 0
fi

need_firewalld

# --- remove -----------------------------------------------------------------
if [ "$mode" = remove ]; then
  changed=0
  for set in "$SET4" "$SET6"; do
    if fw --permanent --zone="$ZONE" --query-source="ipset:$set" >/dev/null 2>&1; then
      fw --permanent --zone="$ZONE" --remove-source="ipset:$set" >/dev/null; changed=1
    fi
    if has_set "$set"; then
      fw --permanent --delete-ipset="$set" >/dev/null; changed=1
    fi
  done
  if [ "$changed" -eq 1 ]; then guard_reload; fw --reload >/dev/null; fi
  echo "removed the gui_block ipsets and their drop rule"
  exit 0
fi

# --- apply ------------------------------------------------------------------
# Never cut off the session this script is running in.
if [ -n "${SSH_CLIENT:-}" ]; then
  me=${SSH_CLIENT%% *}; me=${me#::ffff:}
  if grep -qx "$me/32" "$work/new4"; then
    echo "refusing: your own SSH address $me is in the plan" >&2
    exit 1
  fi
fi

# Decide first whether a reload is needed, and check that it is safe BEFORE
# changing anything: a refusal must not leave half the setup behind.
has_runtime_set() {
  local sets
  sets=" $(fw --get-ipsets) "
  case "$sets" in *" $1 "*) return 0 ;; *) return 1 ;; esac
}
need_reload=0
for set in "$SET4" "$SET6"; do
  has_set "$set" || need_reload=1
  has_runtime_set "$set" || need_reload=1
  fw --permanent --zone="$ZONE" --query-source="ipset:$set" >/dev/null 2>&1 || need_reload=1
done
if [ "$need_reload" -eq 1 ]; then
  guard_reload
  for pair in "$SET4:inet" "$SET6:inet6"; do
    set=${pair%%:*}; family=${pair##*:}
    if ! has_set "$set"; then
      fw --permanent --new-ipset="$set" --type=hash:net --option=family="$family" >/dev/null
    fi
    if ! fw --permanent --zone="$ZONE" --query-source="ipset:$set" >/dev/null 2>&1; then
      fw --permanent --zone="$ZONE" --add-source="ipset:$set" >/dev/null
    fi
  done
  fw --reload >/dev/null
  echo "created the ipsets and attached them to the $ZONE zone"
fi

for pair in "$SET4:new4" "$SET6:new6"; do
  set=${pair%%:*}; new=$work/${pair##*:}
  fw --ipset="$set" --get-entries | tr ' ' '\n' | sed '/^$/d' | sort -u > "$work/cur"
  comm -13 "$work/cur" "$new" > "$work/add"
  comm -23 "$work/cur" "$new" > "$work/del"
  ndel=$(wc -l < "$work/del")
  if [ "$ndel" -gt "$MAX_REMOVE" ] && [ "$force" -ne 1 ]; then
    echo "refusing: $set would lose $ndel entries (limit $MAX_REMOVE). Use --force if that is intended." >&2
    exit 1
  fi
  # Runtime and permanent are both updated, so a reload or reboot keeps them.
  for scope in "" "--permanent"; do
    if [ -s "$work/add" ]; then
      fw $scope --ipset="$set" --add-entries-from-file="$work/add" >/dev/null
    fi
    if [ -s "$work/del" ]; then
      fw $scope --ipset="$set" --remove-entries-from-file="$work/del" >/dev/null
    fi
  done
  echo "$set: added $(wc -l < "$work/add"), removed $ndel, now $(wc -l < "$work/new${set##gui_block}") entries"
done
