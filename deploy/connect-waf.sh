#!/bin/bash
# connect-waf.sh — connect the HTTPS frontend to the WAF agent, or undo it.
#
#   sudo bash connect-waf.sh            connect (frontend https_in)
#   sudo bash connect-waf.sh --remove   take the WAF out of HAProxy again
#
# Detection only: the connection adds NO deny rule, so nothing is blocked and
# nothing answers 500 if the agent is down (fail-open). The change goes
# through haproxy-gui-apply, which validates with `haproxy -c`, keeps a
# backup in /etc/haproxy/backups and rolls back by itself if the reload fails.
# Only the frontend named below is touched; port 80 and the GUI port are not.
set -euo pipefail

FRONTEND="${WAF_FRONTEND:-https_in}"
METRICS="${WAF_METRICS_URL:-http://127.0.0.1:9101}"
ACTIVE=/etc/haproxy/haproxy.cfg
SPOE=/etc/haproxy/waf.cfg
STAGING=/var/lib/haproxy-gui/staging
APPLY=/usr/local/sbin/haproxy-gui-apply
BEGIN="# haproxy-gui:waf begin"
END="# haproxy-gui:waf end"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
[ -x "$APPLY" ] || { echo "$APPLY missing: install the gateway release first" >&2; exit 1; }
[ -d "$STAGING" ] || { echo "$STAGING missing: install the gateway release first" >&2; exit 1; }

work="$STAGING/haproxy.cfg.waf-$(date +%s)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if [ "${1:-}" = "--remove" ]; then
  grep -qF "$BEGIN" "$ACTIVE" || { echo "the WAF is not connected, nothing to remove"; exit 0; }
  echo "==> removing the WAF blocks from the HAProxy config"
  awk -v b="$BEGIN" -v e="$END" 'index($0,b){skip=1} !skip{print} index($0,e){skip=0}' "$ACTIVE" > "$work"
  "$APPLY" "$work"
  echo "done. The agent keeps running but receives no traffic. Stop it with: systemctl stop waf-agent"
  exit 0
fi

echo "==> checking the agent is up"
curl -fsS --max-time 3 "$METRICS/healthz" >/dev/null || {
  echo "the agent does not answer at $METRICS/healthz. Run install-waf-agent.sh first." >&2
  exit 1
}
ALREADY=0; grep -qF "$BEGIN" "$ACTIVE" && ALREADY=1
grep -q "^frontend $FRONTEND\b" "$ACTIVE" || { echo "no 'frontend $FRONTEND' in $ACTIVE" >&2; exit 1; }

echo "==> writing the SPOE file $SPOE"
[ -f "$SPOE" ] && cp -p "$SPOE" "$SPOE.bak-$(date +%s)"
cat > "$tmp/waf.cfg" <<'EOF'
[waf]
spoe-agent waf-agent
    groups      waf-req
    option      var-prefix      waf
    option      set-on-error    error
    timeout     hello           2s
    timeout     idle            2m
    timeout     processing      200ms
    use-backend waf_agent
    log         global

spoe-message coraza-req
    args app=var(txn.waf.app) src-ip=src src-port=src_port dst-ip=dst dst-port=dst_port method=method path=path query=query version=req.ver headers=req.hdrs body=req.body exportRuleIDs=bool(false)

spoe-group waf-req
    messages coraza-req
EOF
install -o root -g haproxy -m 640 "$tmp/waf.cfg" "$SPOE"

if [ "$ALREADY" -eq 1 ]; then
  # Connected before: only the SPOE file may have changed. Check and reload.
  echo "==> already connected; refreshing the SPOE file and reloading HAProxy"
  /usr/sbin/haproxy -c -q -f "$ACTIVE" || { echo "haproxy -c failed; restoring the previous SPOE file" >&2;     cp -p "$(ls -t "$SPOE".bak-* | head -1)" "$SPOE"; exit 1; }
  systemctl reload haproxy
  sleep 3
  curl -sk -o /dev/null -m 10 -H 'Host: oms.cni.net.id' 'https://127.0.0.1/?waf_probe=3' || true
  sleep 2
  echo "requests counted by the agent: $(curl -fsS --max-time 3 "$METRICS/metrics" | awk '/^coraza_requests_total/{s+=$NF} END{print s+0}')"
  exit 0
fi

# Lines for the frontend, placed right after its "capture request header Host"
# line so they run before use_backend.
cat > "$tmp/frontend.txt" <<'EOF'
        http-request set-var(txn.waf.app) str(main)
        filter spoe engine waf config /etc/haproxy/waf.cfg
        http-request send-spoe-group waf waf-req
EOF
cat > "$tmp/backend.txt" <<'EOF'
backend waf_agent
    mode tcp
    timeout connect 5s
    timeout server  3m
    server waf1 127.0.0.1:9000 maxconn 1000
EOF

echo "==> adding the WAF to frontend $FRONTEND"
awk -v fe="$FRONTEND" -v blk="$tmp/frontend.txt" -v b="$BEGIN" -v e="$END" '
  /^(frontend|backend|listen|defaults|global|userlist)([ \t]|$)/ { inside = ($1 == "frontend" && $2 == fe) }
  { print }
  inside && !done && /^[ \t]*capture request header Host len 64/ {
    print "        " b
    while ((getline l < blk) > 0) print l
    print "        " e
    close(blk); done = 1
  }
  END { if (!done) exit 3 }
' "$ACTIVE" > "$work" || { echo "no 'capture request header Host len 64' line found in frontend $FRONTEND; edit by hand with the WAF page" >&2; rm -f "$work"; exit 1; }
{ printf '\n%s\n' "$BEGIN"; cat "$tmp/backend.txt"; printf '%s\n' "$END"; } >> "$work"

echo "==> changes to be applied"
diff -u "$ACTIVE" "$work" || true

before=$(curl -fsS --max-time 3 "$METRICS/metrics" | awk '/^coraza_requests_total/{s+=$NF} END{print s+0}')
"$APPLY" "$work"

echo "==> checking"
sleep 3
systemctl is-active haproxy
curl -sk -o /dev/null -m 10 -H 'Host: oms.cni.net.id' 'https://127.0.0.1/?waf_probe=1' || true
sleep 2
after=$(curl -fsS --max-time 3 "$METRICS/metrics" | awk '/^coraza_requests_total/{s+=$NF} END{print s+0}')
echo "requests seen by the agent: $before -> $after"
[ "$after" -gt "$before" ] && echo "connected: HAProxy is sending requests to the WAF." \
  || echo "WARNING: the agent saw no new request. Check: journalctl -u haproxy -n 50; undo with: sudo bash $0 --remove" >&2
echo "To undo: sudo bash $0 --remove"
