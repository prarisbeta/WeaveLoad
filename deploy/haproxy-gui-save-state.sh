#!/bin/bash
# haproxy-gui-save-state.sh - dumps HAProxy's runtime server states (MAINT and
# DRAIN set from the GUI, weights) to the file that "load-server-state-from-file
# global" reads at start. Runs as root from systemd, so a plain
# "systemctl restart haproxy", a reboot or a crash keeps servers that an
# operator switched off:
#   - ExecStop of haproxy.service, while the socket is still alive;
#   - a timer every 30 seconds, for crashes and direct reloads.
# Unlike the apply/restart helpers it never deletes the old snapshot when the
# dump fails (HAProxy is stopped, the socket is gone): the last good snapshot
# is exactly what the next start needs.
set -uo pipefail

ADMIN_SOCKET="/var/lib/haproxy/stats"
STATE_DIR="/var/lib/haproxy-gui-state"
STATE_FILE="$STATE_DIR/server-state"

[ -S "$ADMIN_SOCKET" ] || exit 0
command -v nc >/dev/null 2>&1 || { echo "nc not installed, cannot save server state" >&2; exit 0; }

mkdir -p -- "$STATE_DIR"
# mktemp -p uses O_EXCL, so it cannot land on a planted symlink.
tmp=$(mktemp -p "$STATE_DIR" server-state.XXXXXX) || exit 0
if echo "show servers state" | timeout 5 nc -U "$ADMIN_SOCKET" > "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
  chmod 644 -- "$tmp"
  mv -f -- "$tmp" "$STATE_FILE"
else
  rm -f -- "$tmp"
fi
exit 0
