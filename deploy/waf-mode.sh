#!/bin/bash
# waf-mode.sh — switch the WAF between detection and blocking, or show it.
#
#   sudo bash waf-mode.sh status
#   sudo bash waf-mode.sh block [--only host1,host2]   start blocking
#   sudo bash waf-mode.sh detect                       back to detection only
#
# Blocking needs BOTH halves: the agent's SecRuleEngine On (it must decide to
# interrupt) and a deny line in HAProxy (it must act on the decision). This
# script sets both, in that order, and undoes the first if the second fails.
#
# The deny line never fires for the IPs in /etc/haproxy/maps/allowlist_ip.lst,
# and it never reacts to the agent's error variable, so a dead agent still
# lets traffic through. --only limits blocking to the listed Host names, for a
# gradual start on a low-risk site.
#
# It refuses to start blocking until the agent has counted at least one
# request, because blocking on a path that was never shown to work only hides
# the problem. Use --force to skip that check.
set -euo pipefail

CONF=/etc/waf-agent/config.yaml
ACTIVE=/etc/haproxy/haproxy.cfg
STAGING=/var/lib/haproxy-gui/staging
APPLY=/usr/local/sbin/haproxy-gui-apply
METRICS="${WAF_METRICS_URL:-http://127.0.0.1:9101}"
BEGIN="# haproxy-gui:waf begin"
END="# haproxy-gui:waf end"
DENY_MARK="# haproxy-gui:waf deny"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
mode="${1:-}"; shift || true
only=""; force=0
while [ $# -gt 0 ]; do
  case "$1" in
    --only) only="${2:-}"; shift 2 ;;
    --force) force=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

engine() { grep -E '^\s*SecRuleEngine\s' "$CONF" | tail -1 | awk '{print $2}'; }
denying() { grep -qF "$DENY_MARK" "$ACTIVE"; }
counted() { curl -fsS --max-time 3 "$METRICS/metrics" | awk '/^coraza_requests_total/{s+=$NF} END{print s+0}'; }

status() {
  echo "agent SecRuleEngine : $(engine)"
  if denying; then echo "HAProxy deny line   : active"; else echo "HAProxy deny line   : none"; fi
  grep -qF "$BEGIN" "$ACTIVE" && echo "WAF connected       : yes" || echo "WAF connected       : no"
  echo "requests counted    : $(counted 2>/dev/null || echo unreachable)"
}

# apply_haproxy <awk program> [awk -v args...] edits the active config through
# haproxy-gui-apply (validation, backup, automatic rollback on a failed reload).
apply_haproxy() {
  local work="$STAGING/haproxy.cfg.wafmode-$(date +%s)"
  awk "$@" "$ACTIVE" > "$work"
  "$APPLY" "$work"
}

case "$mode" in
status) status ;;

block)
  grep -qF "$BEGIN" "$ACTIVE" || { echo "the WAF is not connected to HAProxy: run connect-waf.sh first" >&2; exit 1; }
  curl -fsS --max-time 3 "$METRICS/healthz" >/dev/null || { echo "the agent does not answer: not starting to block" >&2; exit 1; }
  if [ "$force" -ne 1 ] && [ "$(counted)" -lt 1 ]; then
    echo "the agent has not counted a single request, so the path to it is unverified." >&2
    echo "Fix that first (see the WAF page and: journalctl -u waf-agent), or use --force." >&2
    exit 1
  fi
  denying && { echo "already blocking (use detect to undo)"; exit 0; }

  # Behind Cloudflare src is a Cloudflare address, so a request from Cloudflare is
  # exempt when the client address it forwards is on the allowlist. The header is
  # trusted only from Cloudflare's ranges. Keep in sync with haproxycfg.WAFDenyCondition.
  cf_cidrs='173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32'
  base='{ var(txn.waf.action) -m str deny } !{ src -f /etc/haproxy/maps/allowlist_ip.lst }'
  only_cond=''
  if [ -n "$only" ]; then
    hosts=$(echo "$only" | tr ',' ' ')
    case "$hosts" in *[!A-Za-z0-9._\ -]*) echo "--only takes host names separated by commas" >&2; exit 2 ;; esac
    only_cond=" { hdr(host),lower,field(1,:) -m str $hosts }"
  fi
  cond="$base !{ src $cf_cidrs }$only_cond || $base !{ req.hdr_ip(CF-Connecting-IP) -f /etc/haproxy/maps/allowlist_ip.lst }$only_cond"
  line="        http-request deny deny_status 403 if $cond $DENY_MARK"

  echo "==> 1/2 agent: SecRuleEngine On"
  cp -p "$CONF" "$CONF.bak-$(date +%s)"
  sed -i -E 's/^(\s*)SecRuleEngine\s+\S+/\1SecRuleEngine On/' "$CONF"
  sudo -u waf /usr/local/bin/waf-agent -validate -config "$CONF"
  systemctl restart waf-agent
  sleep 2
  curl -fsS --max-time 3 "$METRICS/healthz" >/dev/null || {
    echo "the agent did not come back; restoring its config" >&2
    cp -p "$(ls -t "$CONF".bak-* | head -1)" "$CONF"; systemctl restart waf-agent; exit 1; }

  echo "==> 2/2 HAProxy: deny line inside the WAF block of the frontend"
  if ! apply_haproxy -v l="$line" -v e="$END" '
      !done && index($0, e) { print l; done = 1 }
      { print }
      END { if (!done) exit 3 }'; then
    echo "HAProxy was not changed; putting the agent back in detection mode" >&2
    sed -i -E 's/^(\s*)SecRuleEngine\s+\S+/\1SecRuleEngine DetectionOnly/' "$CONF"
    systemctl restart waf-agent
    exit 1
  fi
  echo
  status
  echo
  echo "Blocking is on${only:+ for: $only}. Undo at once with: sudo bash $0 detect"
  ;;

detect)
  echo "==> HAProxy: removing the deny line"
  if denying; then
    apply_haproxy -v m="$DENY_MARK" 'index($0, m) { next } { print }'
  fi
  echo "==> agent: SecRuleEngine DetectionOnly"
  cp -p "$CONF" "$CONF.bak-$(date +%s)"
  sed -i -E 's/^(\s*)SecRuleEngine\s+\S+/\1SecRuleEngine DetectionOnly/' "$CONF"
  sudo -u waf /usr/local/bin/waf-agent -validate -config "$CONF"
  systemctl restart waf-agent
  echo
  status
  ;;

*)
  echo "usage: $0 status | block [--only host1,host2] [--force] | detect" >&2
  exit 2
  ;;
esac
