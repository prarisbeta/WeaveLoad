#!/bin/bash
# install-vpn.sh — install the admin VPN on THIS server, from an extracted
# release. Run apply-release.sh first: it brings the sudoers rule.
#
#   sudo bash deploy/install-vpn.sh <network/24> <public-ip>
#   e.g. sudo bash deploy/install-vpn.sh 10.77.1.0/24 103.31.159.8
#
# Safe to run again: an existing state file (server key and devices) is kept.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$(dirname "$HERE")/bin/konsolgw-vpnd"
STATE=/etc/haproxy-gui/vpn/state.json
PORT=51820

die() { echo "!! $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
[ $# -eq 2 ] || die "usage: $0 <network/24> <public-ip>"
[ -c /dev/net/tun ] || die "no /dev/net/tun on this server, nothing was changed"
command -v ip >/dev/null || die "the 'ip' command is missing, nothing was changed"
[ -f "$BIN" ] || die "no $BIN, run from an extracted release"
grep -q haproxy-gui-vpn /etc/sudoers.d/haproxy-gui 2>/dev/null || die "run deploy/apply-release.sh first, nothing was changed"

# init checks both arguments and writes nothing when either is wrong.
chmod 755 "$BIN"
if [ -f "$STATE" ]; then
  echo "NOTE  $STATE exists: network and address stay as they were"
else
  # A network this server already routes would be pulled into the tunnel.
  inside=$(ip -4 route show table main root "$1" 2>/dev/null || true)
  around=$(ip -4 route show table main match "$1" 2>/dev/null | grep -v '^default' || true)
  [ -z "$inside$around" ] || die "$1 overlaps a route of this server, pick another network: $inside $around"
  "$BIN" init "$1" "$2"
fi

install -o root -g root -m 755 "$BIN" /usr/local/bin/konsolgw-vpnd
install -o root -g root -m 750 "$HERE/haproxy-gui-vpn.sh" /usr/local/sbin/haproxy-gui-vpn
install -o root -g root -m 644 "$HERE/konsolgw-vpnd.service" /etc/systemd/system/konsolgw-vpnd.service

# No --reload: it would drop runtime-only rules such as the block list.
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --add-port="$PORT/udp"
  firewall-cmd --permanent --add-port="$PORT/udp"
elif command -v ufw >/dev/null; then
  ufw allow "$PORT/udp"
else
  echo "NOTE  no firewalld or ufw found: open UDP $PORT yourself"
fi

systemctl daemon-reload
systemctl enable konsolgw-vpnd
systemctl restart konsolgw-vpnd
sleep 2
systemctl is-active --quiet konsolgw-vpnd || { journalctl -u konsolgw-vpnd -n 20 --no-pager >&2; die "konsolgw-vpnd did not start"; }
/usr/local/sbin/haproxy-gui-vpn status | grep -q '"Running":true' || die "the tunnel does not answer"
echo "PASS  VPN running on UDP $PORT. Add devices on the GUI's VPN page."
