#!/bin/bash
# snapshot-itest.sh — restoring a snapshot taken before the VPN was installed
# must stop the tunnel, not only delete its files. Not shipped in releases.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "${BASH_SOURCE[0]}")"
ROOT="$(pwd -W 2>/dev/null || pwd)"
docker run --rm -v "$ROOT:/d:ro" golang:1.26-alpine sh -c '
  apk add -q bash tar coreutils findutils >/dev/null
  mkdir -p /usr/sbin /etc/systemd/system /etc/haproxy
  printf "%s\n" "#!/bin/sh" "echo \$* >>/tmp/calls" >/usr/bin/systemctl
  printf "#!/bin/sh\\nexit 0\\n" >/usr/sbin/haproxy
  chmod 755 /usr/bin/systemctl /usr/sbin/haproxy
  : >/etc/haproxy/haproxy.cfg
  bash /d/haproxy-gui-snapshot.sh create before >/dev/null || exit 1
  : >/etc/systemd/system/konsolgw-vpnd.service
  bash /d/haproxy-gui-snapshot.sh restore latest --yes >/dev/null || exit 1
  if grep -q "disable --now konsolgw-vpnd" /tmp/calls; then echo "PASS  rollback stops the tunnel"; else echo "FAIL  rollback stops the tunnel"; exit 1; fi
'
