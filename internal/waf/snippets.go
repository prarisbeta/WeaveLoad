package waf

import (
	"fmt"
	"strings"

	"haproxy-gui/internal/haproxycfg"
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

// SPOEConfig is the HAProxy-side SPOE file. The agent recognises requests only
// by the message name "coraza-req" (and "coraza-res"); any other name is
// counted as an unknown message and never evaluated, so that name must stay.
// The group and the variable prefix are ours to choose.
//
// It is not shown in the GUI, which does not name the agent.
// SPOEConfig is the HAProxy-side SPOE file. It sends request metadata only
// (URI, headers). The request body is empty unless the frontend also sets
// "option http-buffer-request", which delays every request until its body
// has arrived; that is left off until the detect-only review is done.
func SPOEConfig() string {
	return `[waf]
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
`
}

// BackendBlock is the top-level backend that reaches the agent. A defaults
// section with HTTP-only options (httpchk, forwardfor) makes haproxy -c warn
// about this tcp backend; HAProxy 2.8 has no "no option" form to undo them,
// and the warnings are harmless because the server has no "check".
func (c Config) BackendBlock() string {
	return fmt.Sprintf(`backend waf_agent
    mode tcp
    timeout connect 5s
    timeout server  3m
    server waf1 %s maxconn 1000
`, c.Bind)
}

// FrontendLines are the lines for a frontend that should be inspected, in
// the order HAProxy needs: the application name first, then the filter,
// then the request to the agent. Fail-open: nothing here denies on the
// agent's error, so a dead agent lets traffic through unchecked instead of
// answering 500 for every site.
func (c Config) FrontendLines() string {
	return fmt.Sprintf(`    http-request set-var(txn.waf.app) str(%s)
    filter spoe engine waf config %s
    http-request send-spoe-group waf waf-req
`, c.App, c.SPOEFile)
}

// HAProxySnippet is what to add to the HAProxy config, as shown on the page.
// The deny line is commented out; turn it on only after the detect-only
// review.
func (c Config) HAProxySnippet() string {
	return "# 1. A backend for the agent (top level of the HAProxy config)\n" + c.BackendBlock() +
		"\n# 2. Inside each frontend that should be inspected\n" + c.FrontendLines() +
		"\n# 3. Blocking. Leave commented while the agent runs with\n" +
		"#    SecRuleEngine DetectionOnly. Never deny on txn.waf.error (fail-open).\n" +
		"#http-request deny deny_status 403 if " + haproxycfg.WAFDenyCond + "\n"
}

// InstallState reports which parts of the snippet are already in haproxy.cfg.
type InstallState struct {
	Backend     bool `json:"backend"`       // a backend that points at the agent
	Filter      bool `json:"filter"`        // a "filter spoe" using coraza.cfg
	Blocking    bool `json:"blocking"`      // an uncommented deny on txn.waf.action
	DenyOnError bool `json:"deny_on_error"` // a deny on txn.waf.error: the fail-closed trap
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
		case strings.HasPrefix(line, "http-request deny") && strings.Contains(line, "txn.waf.error"):
			st.DenyOnError = true
		case strings.HasPrefix(line, "http-request deny") && strings.Contains(line, "txn.waf.action"):
			st.Blocking = true
		}
	}
	return st
}
