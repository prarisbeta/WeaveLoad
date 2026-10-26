package waf

import (
	"fmt"
	"strings"
)

// Config says where the agent lives. It comes from the environment; see
// cmd/haproxy-gui/main.go.
type Config struct {
	Enabled    bool
	MetricsURL string // coraza-spoa --metrics-addr, e.g. http://127.0.0.1:9101
	LogPath    string // the agent's JSON log
	App        string // application name sent in txn.coraza.app
	Bind       string // the SPOA listen address, e.g. 127.0.0.1:9000
	SPOEFile   string // where coraza.cfg lives for HAProxy
}

// DefaultConfig fills the usual single-host layout.
func DefaultConfig() Config {
	return Config{
		MetricsURL: "http://127.0.0.1:9101",
		LogPath:    "/var/log/waf/waf.log",
		App:        "main",
		Bind:       "127.0.0.1:9000",
		SPOEFile:   "/etc/haproxy/waf.cfg",
	}
}

// SPOEConfig is the HAProxy-side coraza.cfg. Request inspection only: the
// body is the buffered request body, so the frontend needs
// "option http-buffer-request".
func SPOEConfig() string {
	return `[waf]
spoe-agent waf-agent
    groups      waf-req
    option      var-prefix      waf
    option      set-on-error    error
    timeout     hello           2s
    timeout     idle            2m
    timeout     processing      500ms
    use-backend waf_agent
    log         global

spoe-message waf-req
    args app=var(txn.waf.app) src-ip=src src-port=src_port dst-ip=dst dst-port=dst_port method=method path=path query=query version=req.ver headers=req.hdrs body=req.body exportRuleIDs=bool(false)

spoe-group waf-req
    messages waf-req
`
}

// HAProxySnippet is what to add to haproxy.cfg. It is fail-open on purpose:
// nothing denies on txn.coraza.error, so a dead or slow agent lets traffic
// through unchecked instead of answering 500 for every site. The deny line
// is commented out; turn it on only after the detect-only review.
func (c Config) HAProxySnippet() string {
	return fmt.Sprintf(`# 1. A backend for the agent (top level of the HAProxy config)
backend waf_agent
    mode tcp
    timeout connect 5s
    timeout server  3m
    server waf1 %s

# 2. Inside each frontend that should be inspected
    option http-buffer-request
    http-request set-var(txn.waf.app) str(%s)
    filter spoe engine waf config %s
    http-request send-spoe-group waf waf-req

# 3. Blocking. Leave commented while the agent runs with
#    SecRuleEngine DetectionOnly. Never deny on txn.waf.error (fail-open).
#http-request deny deny_status 403 if { var(txn.waf.action) -m str deny }
`, c.Bind, c.App, c.SPOEFile)
}

// InstallState reports which parts of the snippet are already in haproxy.cfg.
type InstallState struct {
	Backend     bool `json:"backend"`       // a backend that points at the agent
	Filter      bool `json:"filter"`        // a "filter spoe" using coraza.cfg
	Blocking    bool `json:"blocking"`      // an uncommented deny on txn.coraza.action
	DenyOnError bool `json:"deny_on_error"` // a deny on txn.coraza.error: the fail-closed trap
}

// Installed inspects haproxy.cfg text. It only reads; comment lines are
// ignored so the commented deny in the snippet does not count as blocking.
func Installed(haproxyCfg string) InstallState {
	var st InstallState
	for _, raw := range strings.Split(haproxyCfg, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "backend ") && strings.Contains(line, "waf_agent"):
			st.Backend = true
		case strings.HasPrefix(line, "filter spoe") && strings.Contains(line, "waf"):
			st.Filter = true
		case strings.Contains(line, "deny") && strings.Contains(line, "txn.waf.error"):
			st.DenyOnError = true
		case strings.Contains(line, "deny") && strings.Contains(line, "txn.waf.action"):
			st.Blocking = true
		}
	}
	return st
}
