#!/bin/bash
# haproxy-gui-restart.sh — runs as root via a narrow sudoers rule (see
# deploy/sudoers.haproxy-gui). Takes no arguments: unlike haproxy-gui-apply.sh
# there is nothing to parametrize, since a restart never changes what config
# is loaded. Only for cases a reload can't fix (a wedged worker, a config
# applied outside the GUI, a leaked fd) — it briefly drops in-flight
# connections, which "systemctl reload haproxy" (used by the apply/rollback
# path) does not.
set -euo pipefail

[ $# -eq 0 ] || { echo "usage: $0" >&2; exit 2; }

# A restart empties HAProxy's memory, including every server switched off from
# the GUI at runtime. Dump that state first, as haproxy-gui-apply.sh does
# before a reload, so the config's server-state-file brings it back.
ADMIN_SOCKET="/var/lib/haproxy/stats"
STATE_DIR="/var/lib/haproxy-gui-state"
STATE_FILE="$STATE_DIR/server-state"
if [ -S "$ADMIN_SOCKET" ]; then
  mkdir -p -- "$STATE_DIR"
  tmp=$(mktemp -p "$STATE_DIR" server-state.XXXXXX) || tmp=""
  if [ -n "$tmp" ]; then
    if echo "show servers state" | timeout 5 nc -U "$ADMIN_SOCKET" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
      mv -f -- "$tmp" "$STATE_FILE"
      echo "saved server state to $STATE_FILE"
    else
      # Never leave an old snapshot behind: it would re-apply stale states.
      rm -f -- "$tmp" "$STATE_FILE"
      echo "warning: could not save server state; runtime states reset on restart" >&2
    fi
  fi
fi

# The WAF agent goes first. HAProxy lets traffic through when the agent is
# away (fail-open), so this order never leaves a site down, and the restarted
# HAProxy finds the agent ready. An agent that fails to restart is reported
# but does not stop HAProxy's own restart.
if systemctl list-unit-files waf-agent.service --no-legend 2>/dev/null | grep -q '^waf-agent'; then
  if systemctl restart waf-agent; then
    echo "restarted waf-agent"
  else
    echo "warning: waf-agent did not restart" >&2
  fi
fi

systemctl restart haproxy
echo "restarted haproxy"
