#!/bin/bash
# vpn-itest.sh — a real handshake between two containers, then a revoke.
# Needs Docker with /dev/net/tun; privileged so /proc/sys is writable, as on a
# real server. Not shipped in releases.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$(pwd -W 2>/dev/null || pwd)"
NET=vpnit SRV=vpnit-server CLI=vpnit-client CLI2=vpnit-client2
fail=0

cleanup() {
  docker rm -f $SRV $CLI $CLI2 >/dev/null 2>&1
  docker network rm $NET >/dev/null 2>&1
  rm -rf .superpowers/vpnit
}
trap cleanup EXIT
cleanup

mkdir -p .superpowers/vpnit
docker run --rm -v "$ROOT:/src" -w /src -v gocache:/root/.cache/go-build -v gomod:/go/pkg/mod -e CGO_ENABLED=0 \
  golang:1.26-alpine go build -o .superpowers/vpnit/konsolgw-vpnd ./cmd/konsolgw-vpnd || exit 1

docker network create $NET >/dev/null || exit 1
for c in $SRV $CLI $CLI2; do
  docker run -d --name $c --network $NET --privileged --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 -v "$ROOT/.superpowers/vpnit:/w" golang:1.26-alpine sleep 600 >/dev/null || exit 1
  docker exec $c sh -c 'apk add -q --no-cache iproute2 wireguard-tools-wg' || exit 1
done

check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }

docker exec $SRV sh -c "/w/konsolgw-vpnd init 10.77.9.0/24 $SRV && (/w/konsolgw-vpnd run >/w/server.log 2>&1 &) && sleep 2 && test -S /var/run/wireguard/wg0.sock" || { docker exec $SRV cat /w/server.log; exit 1; }
docker exec $CLI sh -c 'wg genkey >/w/client.key && wg pubkey </w/client.key >/w/client.pub' || exit 1
docker exec $SRV sh -c '/w/konsolgw-vpnd add laptop "$(cat /w/client.pub)" test@example.id' >/dev/null || exit 1
server_pub=$(docker exec $SRV /w/konsolgw-vpnd status | sed 's/.*"ServerPublicKey":"\([^"]*\)".*/\1/')

# The client is a second konsolgw-vpnd device configured with wg, so the test
# does not depend on the host kernel having WireGuard.
docker exec $CLI sh -c "/w/konsolgw-vpnd init 10.77.99.0/24 x && (/w/konsolgw-vpnd run >/w/client.log 2>&1 &) && sleep 2 &&
  wg set wg0 private-key /w/client.key peer '$server_pub' endpoint $SRV:51820 allowed-ips 10.77.9.1/32 &&
  ip addr flush dev wg0 && ip addr add 10.77.9.2/32 dev wg0 && ip route add 10.77.9.1/32 dev wg0" || exit 1

check handshake "docker exec $CLI ping -c 3 -W 2 10.77.9.1 >/dev/null"
check "handshake reported" "docker exec $SRV /w/konsolgw-vpnd status | grep -qv '\"LastHandshake\":\"0001'"
check "forwarding off" "[ \"\$(docker exec $SRV cat /proc/sys/net/ipv4/conf/wg0/forwarding)\" = 0 ]"
# A second device coming and going must not reset the first one's session.
docker exec $CLI2 sh -c 'wg genkey >/tmp/k && wg pubkey </tmp/k >/w/client2.pub' || exit 1
rx() { docker exec $SRV /w/konsolgw-vpnd status | grep -o '"LastHandshake":"[^"]*"' | head -1; } # laptop is listed first
before=$(rx)
docker exec $SRV sh -c '/w/konsolgw-vpnd add phone "$(cat /w/client2.pub)" test@example.id' >/dev/null || fail=1
check "add keeps other sessions" "[ \"$(rx)\" = \"$before\" ]"
docker exec $SRV /w/konsolgw-vpnd remove phone >/dev/null || fail=1
check "remove keeps other sessions" "[ \"$(rx)\" = \"$before\" ]"

# Docker, firewalld masquerade or sysctl can turn forwarding back on for every
# interface; packets from wg0 must still go nowhere but this server.
docker exec $SRV sh -c 'echo 0 >/proc/sys/net/ipv4/ip_forward; echo 1 >/proc/sys/net/ipv4/ip_forward'
check "never routed onward" "! docker exec $SRV ip route get 8.8.8.8 from 10.77.9.2 iif wg0 >/dev/null 2>&1"

docker exec $SRV /w/konsolgw-vpnd remove laptop >/dev/null || fail=1
check revoked "! docker exec $CLI ping -c 3 -W 2 10.77.9.1 >/dev/null"

# A tunnel that dies must exit non-zero so systemd brings it back.
docker exec $SRV sh -c 'pkill -x konsolgw-vpnd; sleep 1; (/w/konsolgw-vpnd run >/w/server.log 2>&1; echo $? >/w/exit) & sleep 2; ip link del wg0; sleep 2'
check "dead tunnel exits non-zero" "docker exec $SRV sh -c 'test -s /w/exit && [ \$(cat /w/exit) != 0 ]'"
[ $fail -eq 0 ] || docker exec $SRV cat /w/server.log
exit $fail
