#!/bin/bash
# haproxy-gui-waf.sh — runs as root via a narrow sudoers rule (see
# deploy/sudoers.haproxy-gui). The GUI's WAF page uses it for the two things a
# web process cannot do itself: write the SPOE file HAProxy reads, and change
# or restart the agent. The HAProxy config itself goes through
# haproxy-gui-apply, not through here.
#
#   haproxy-gui-waf write-spoe              write /etc/haproxy/waf.cfg
#   haproxy-gui-waf set-engine On|DetectionOnly
#   haproxy-gui-waf restart                 restart the agent
#
# The sub-commands are fixed and set-engine takes one of two literal words, so
# nothing the web user sends reaches a shell or a file path.
set -euo pipefail

CONF=/etc/waf-agent/config.yaml
SPOE=/etc/haproxy/waf.cfg
METRICS="${WAF_METRICS_URL:-http://127.0.0.1:9101}"
UNIT=waf-agent

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
cmd="${1:-}"

healthy() {
  local i
  for i in 1 2 3 4 5 6; do
    curl -fsS --max-time 2 "$METRICS/healthz" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

case "$cmd" in
write-spoe)
  [ $# -eq 1 ] || { echo "usage: $0 write-spoe" >&2; exit 2; }
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' EXIT
  cat > "$tmp" <<'EOF'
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
  if [ -f "$SPOE" ] && cmp -s "$tmp" "$SPOE"; then
    echo "SPOE file already up to date"
    exit 0
  fi
  [ -f "$SPOE" ] && cp -p "$SPOE" "$SPOE.bak-$(date +%s)"
  install -o root -g haproxy -m 640 "$tmp" "$SPOE"
  echo "SPOE file written"
  ;;

set-engine)
  [ $# -eq 2 ] || { echo "usage: $0 set-engine On|DetectionOnly" >&2; exit 2; }
  case "$2" in On|DetectionOnly) engine="$2" ;; *) echo "engine must be On or DetectionOnly" >&2; exit 2 ;; esac
  [ -f "$CONF" ] || { echo "agent is not installed ($CONF missing)" >&2; exit 1; }
  current=$(grep -E '^\s*SecRuleEngine\s' "$CONF" | tail -1 | awk '{print $2}')
  if [ "$current" = "$engine" ]; then
    echo "engine already $engine"
    exit 0
  fi
  backup="$CONF.bak-$(date +%s)"
  cp -p "$CONF" "$backup"
  sed -i -E "s/^(\s*)SecRuleEngine\s+\S+/\1SecRuleEngine $engine/" "$CONF"
  restore() {
    cp -p "$backup" "$CONF"
    systemctl restart "$UNIT" || true
  }
  if ! sudo -u waf /usr/local/bin/waf-agent -validate -config "$CONF" >/dev/null 2>&1; then
    cp -p "$backup" "$CONF"
    echo "the agent rejected the new setting; nothing changed" >&2
    exit 1
  fi
  systemctl restart "$UNIT"
  if ! healthy; then
    echo "the agent did not come back; restoring the previous setting" >&2
    restore
    exit 1
  fi
  echo "engine set to $engine, agent restarted"
  ;;

restart)
  [ $# -eq 1 ] || { echo "usage: $0 restart" >&2; exit 2; }
  systemctl restart "$UNIT"
  healthy || { echo "the agent did not answer after the restart" >&2; exit 1; }
  echo "agent restarted"
  ;;

*)
  echo "usage: $0 write-spoe | set-engine On|DetectionOnly | restart" >&2
  exit 2
  ;;
esac
