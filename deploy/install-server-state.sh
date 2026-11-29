#!/bin/bash
# install-server-state.sh - keeps servers switched off from the GUI across a
# plain "systemctl restart haproxy", a reboot or a crash. Installs the
# save-state helper, a drop-in that dumps the runtime state when HAProxy stops,
# and a timer that dumps it every 30 seconds. Called by apply-release.sh; it
# can also run on its own from an extracted release or the deploy/ directory:
#   sudo bash deploy/install-server-state.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
[ -f "$HERE/haproxy-gui-save-state.sh" ] || { echo "no $HERE/haproxy-gui-save-state.sh" >&2; exit 1; }

install -o root -g root -m 750 "$HERE/haproxy-gui-save-state.sh" /usr/local/sbin/haproxy-gui-save-state
install -d -o root -g root -m 755 /etc/systemd/system/haproxy.service.d
cat > /etc/systemd/system/haproxy.service.d/gui-server-state.conf <<'UNIT'
[Service]
ExecStop=-/usr/local/sbin/haproxy-gui-save-state
UNIT
cat > /etc/systemd/system/haproxy-gui-save-state.service <<'UNIT'
[Unit]
Description=Save HAProxy runtime server states for the next start

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/haproxy-gui-save-state
UNIT
cat > /etc/systemd/system/haproxy-gui-save-state.timer <<'UNIT'
[Unit]
Description=Save HAProxy runtime server states every 30 seconds

[Timer]
OnBootSec=60
OnUnitActiveSec=30
AccuracySec=5

[Install]
WantedBy=timers.target
UNIT
chmod 644 /etc/systemd/system/haproxy.service.d/gui-server-state.conf /etc/systemd/system/haproxy-gui-save-state.service /etc/systemd/system/haproxy-gui-save-state.timer
systemctl daemon-reload
systemctl enable --now haproxy-gui-save-state.timer

command -v nc >/dev/null 2>&1 || echo "WARN  nc (netcat) is not installed: server states cannot be saved. Install it: apt install netcat-openbsd, or yum install nmap-ncat" >&2
grep -qE '^[[:space:]]*server-state-file[[:space:]]' /etc/haproxy/haproxy.cfg && grep -qE '^[[:space:]]*load-server-state-from-file[[:space:]]+global' /etc/haproxy/haproxy.cfg \
  && echo "PASS  haproxy.cfg loads the saved server state" \
  || echo "WARN  haproxy.cfg lacks server-state-file / load-server-state-from-file: servers switched off will come back after a restart. Fix: GUI Pools page, repair button" >&2
/usr/local/sbin/haproxy-gui-save-state
[ -s /var/lib/haproxy-gui-state/server-state ] && echo "PASS  server state saved to /var/lib/haproxy-gui-state/server-state" || echo "WARN  no server state file yet (HAProxy socket missing or nc not installed)" >&2
