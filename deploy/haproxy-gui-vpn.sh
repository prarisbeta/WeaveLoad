#!/bin/bash
# haproxy-gui-vpn — the only VPN commands the web process may run as root.
# "run" and "init" are deliberately not reachable from here; konsolgw-vpnd
# checks the arguments of the three that are.
set -euo pipefail
case "${1:-}" in
  add|remove|status) exec /usr/local/bin/konsolgw-vpnd "$@" ;;
esac
echo "usage: haproxy-gui-vpn add|remove|status" >&2
exit 2
