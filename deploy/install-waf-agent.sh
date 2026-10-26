#!/bin/bash
# install-waf-agent.sh — install the WAF agent (a static binary) on this host,
# in detection-only mode, bound to localhost. It is NOT connected to HAProxy
# by this script: until the filter is pasted into the HAProxy config no
# request reaches it, so installing it cannot change traffic.
#
#   sudo bash install-waf-agent.sh /path/to/waf-agent
#
# Idempotent: the binary and unit are replaced; an existing config is kept.
# Written for CentOS 7 (systemd 219): only directives that version honours.
set -euo pipefail

BIN_SRC="${1:-}"
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
[ -n "$BIN_SRC" ] && [ -f "$BIN_SRC" ] || { echo "usage: $0 /path/to/waf-agent" >&2; exit 2; }

echo "==> checking the binary runs"
chmod 0755 "$BIN_SRC"
"$BIN_SRC" -version | head -3

echo "==> service user and directories"
id waf >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin waf
install -d -o root -g waf -m 750 /etc/waf-agent
# The log directory is world-readable so the gateway (group haproxy) can tail it.
install -d -o waf -g waf -m 755 /var/log/waf

echo "==> installing binary"
install -o root -g root -m 755 "$BIN_SRC" /usr/local/bin/waf-agent

if [ ! -f /etc/waf-agent/config.yaml ]; then
  echo "==> writing detection-only config"
  cat > /etc/waf-agent/config.yaml <<'EOF'
# WAF agent. Listens on localhost only; HAProxy reaches it through the
# backend shown on the gateway's WAF page.
bind: 127.0.0.1:9000

log_level: info
log_file: /var/log/waf/waf.log
log_format: json

# Used when a request names an application that is not declared below.
default_application: main

applications:
  - name: main
    # DetectionOnly: rules run and are logged, nothing is interrupted.
    # Switch to "On" only after reviewing false positives for a week.
    directives: |
      Include @coraza.conf-recommended
      Include @crs-setup.conf.example
      Include @owasp_crs/*.conf
      SecRuleEngine DetectionOnly
    response_check: false
    transaction_ttl_ms: 60000
    log_level: info
    log_file: /var/log/waf/waf.log
    log_format: json
EOF
  chown root:waf /etc/waf-agent/config.yaml
  chmod 640 /etc/waf-agent/config.yaml
else
  echo "==> /etc/waf-agent/config.yaml exists, leaving it untouched"
fi

echo "==> validating the config"
sudo -u waf /usr/local/bin/waf-agent -validate -config /etc/waf-agent/config.yaml

echo "==> systemd unit"
cat > /etc/systemd/system/waf-agent.service <<'EOF'
[Unit]
Description=WAF agent (HAProxy SPOA)
After=network.target

[Service]
Type=simple
User=waf
Group=waf
ExecStart=/usr/local/bin/waf-agent -config=/etc/waf-agent/config.yaml -metrics-addr=127.0.0.1:9101
Restart=always
RestartSec=2s
# Only what systemd 219 (CentOS 7) understands. The host also runs HAProxy,
# so the agent gets a ceiling.
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
CPUQuota=100%
MemoryLimit=1G

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/logrotate.d/waf-agent <<'EOF'
/var/log/waf/waf.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
systemctl daemon-reload
systemctl enable --now waf-agent

echo "==> checking it answers"
sleep 3
systemctl is-active waf-agent
curl -fsS http://127.0.0.1:9101/healthz && echo
echo
echo "done. The gateway's WAF page should now show the agent as healthy."
echo "Nothing sends traffic to it yet; paste the HAProxy configuration from that page when ready."
