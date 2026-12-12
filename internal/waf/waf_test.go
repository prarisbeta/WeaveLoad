package waf

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/haproxycfg"

	"haproxy-gui/internal/security"
)

const sampleMetrics = `# HELP coraza_requests_total HTTP requests received.
# TYPE coraza_requests_total counter
coraza_requests_total{application="main"} 120
coraza_requests_total{application="other"} 5
coraza_transactions_total{application="main",mode="enforce",outcome="allow",suspicious="false"} 90
coraza_transactions_total{application="main",mode="detect_only",outcome="deny",suspicious="false"} 7
coraza_transactions_total{application="main",mode="enforce",outcome="error",suspicious="false"} 2
coraza_transactions_total{application="main",mode="enforce",outcome="allow",suspicious="true"} 4
coraza_rule_matches_total{application="main",rule_id="942100",severity="critical"} 11
coraza_response_uncorrelated_total{application="main",reason="not_found"} 3
coraza_ruleset_info{application="main",ruleset="OWASP_CRS",version="4.25.0"} 1
coraza_handle_spoe_duration_seconds_bucket{application="main",phase="request",result="success",le="0.01"} 50
coraza_handle_spoe_duration_seconds_bucket{application="main",phase="request",result="success",le="0.1"} 90
coraza_handle_spoe_duration_seconds_bucket{application="main",phase="request",result="success",le="0.5"} 100
coraza_handle_spoe_duration_seconds_bucket{application="main",phase="request",result="success",le="+Inf"} 100
coraza_handle_spoe_duration_seconds_count{application="main",phase="request",result="success"} 100
`

func TestParseProm_ReadsLabelsValuesAndSkipsComments(t *testing.T) {
	got := ParseProm(strings.NewReader("# TYPE x counter\nx{a=\"b\\\"c\",d=\"e\"} 3 1700000000\nplain 4.5\nbroken{\nx{a=\"z\"} notanumber\n"))
	if len(got) != 2 {
		t.Fatalf("samples = %+v, want 2", got)
	}
	if got[0].Name != "x" || got[0].Labels["a"] != `b"c` || got[0].Labels["d"] != "e" || got[0].Value != 3 {
		t.Errorf("first sample = %+v", got[0])
	}
	if got[1].Name != "plain" || got[1].Value != 4.5 {
		t.Errorf("second sample = %+v", got[1])
	}
}

func TestStatusFromMetrics(t *testing.T) {
	st := StatusFromMetrics(ParseProm(strings.NewReader(sampleMetrics)))
	if st.Requests != 125 || st.Denied != 7 || st.DetectOnly != 7 || st.RuleMatches != 11 || st.Uncorrelate != 3 {
		t.Errorf("totals = %+v", st)
	}
	if len(st.Apps) != 2 || st.Apps[0].Name != "main" || st.Apps[0].Errors != 2 || st.Apps[0].Suspicious != 4 {
		t.Errorf("apps = %+v", st.Apps)
	}
	if len(st.Rulesets) != 1 || st.Rulesets[0].Name != "OWASP_CRS" || st.Rulesets[0].Version != "4.25.0" {
		t.Errorf("rulesets = %+v", st.Rulesets)
	}
	// 100 requests: 50 under 10 ms, 90 under 100 ms. p95 falls in the 0.1-0.5 bucket.
	if st.HandleP95 <= 0.1 || st.HandleP95 > 0.5 {
		t.Errorf("p95 = %v, want within (0.1, 0.5]", st.HandleP95)
	}
	if w := st.Warnings(); len(w) != 3 { // unhealthy (Healthy unset), slow p95, uncorrelated
		t.Errorf("warnings = %v", w)
	}
}

func TestQuantileWithoutObservationsIsNaN(t *testing.T) {
	if !math.IsNaN(quantile(nil, "m", 0.95, nil)) {
		t.Error("no buckets must give NaN")
	}
}

func TestClient_Status(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metrics":
			fmt.Fprint(w, sampleMetrics)
		case "/healthz":
			fmt.Fprint(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	st := (&Client{MetricsURL: srv.URL + "/"}).Status(context.Background())
	if !st.Reachable || !st.Healthy || st.Requests != 125 {
		t.Errorf("status = %+v", st)
	}

	down := (&Client{MetricsURL: "http://127.0.0.1:1"}).Status(context.Background())
	if down.Reachable || len(down.Warnings()) != 1 {
		t.Errorf("unreachable agent status = %+v", down)
	}
	// An operator sees what to do, not Go's "dial tcp ... connection refused".
	if !strings.Contains(down.Error, "belum dipasang atau belum berjalan") || strings.Contains(down.Error, "dial tcp") {
		t.Errorf("error = %q, want a plain explanation of a refused connection", down.Error)
	}
	if st := (&Client{}).Status(context.Background()); st.Reachable || st.Error == "" {
		t.Errorf("unconfigured status = %+v", st)
	}
}

type fakeTail struct{ batches [][]string }

func (f *fakeTail) ReadNewRaw() ([]string, error) {
	if len(f.batches) == 0 {
		return nil, nil
	}
	b := f.batches[0]
	f.batches = f.batches[1:]
	return b, nil
}

func matchLine(ts time.Time, ip string, id int, tags string) string {
	return fmt.Sprintf(`{"level":"error","match":{"client":%q,"rule_id":%d,"msg":"m%d","severity":"critical","tags":[%s],"uri":"/?q=%%3Cscript%%3E","unique_id":"tx%d"},"time":%q}`,
		ip, id, id, tags, id, ts.UTC().Format(time.RFC3339))
}

func TestCollector_GroupsMatchesPerClientWithRunningTotals(t *testing.T) {
	now := time.Date(2026, 10, 27, 10, 3, 0, 0, time.UTC)
	tail := &fakeTail{batches: [][]string{
		{
			matchLine(now, "::ffff:203.0.113.9", 941100, `"attack-xss"`),
			matchLine(now, "::ffff:203.0.113.9", 942100, `"attack-sqli"`),
			matchLine(now, "198.51.100.4", 913100, `"attack-reputation-scanner"`),
			matchLine(now, "203.0.113.50", 100001, `"local"`), // local rule: ignored
			`{"level":"info","msg":"unrelated"}`,
			`not json "match"`,
		},
		{matchLine(now.Add(time.Minute), "203.0.113.9", 949110, `"anomaly-evaluation"`)},
	}}
	c := &Collector{Tail: tail}

	first := c.Poll(now)
	if len(first) != 2 {
		t.Fatalf("first poll = %+v, want 2 clients (the local rule and junk lines are ignored)", first)
	}
	var xss security.Detection
	for _, d := range first {
		if d.Subject == "203.0.113.9" {
			xss = d
		}
	}
	if xss.Rule != security.RuleWAFAnomaly || xss.Severity != security.SeverityMedium || xss.Count != 2 {
		t.Fatalf("detection = %+v, want waf_anomaly medium with 2 matches for the plain IPv4", xss)
	}
	if m := xss.Evidence["mitre"].([]string); len(m) != 2 || m[0] != "T1059.007" || m[1] != "T1190" {
		t.Errorf("mitre = %v", m)
	}

	second := c.Poll(now.Add(time.Minute))
	if len(second) != 1 || second[0].Rule != security.RuleWAFBlock || second[0].Severity != security.SeverityHigh || second[0].Count != 1 {
		t.Fatalf("second poll = %+v, want one waf_block high", second)
	}
	if second[0].Evidence["attack_matches"] != 2 {
		t.Errorf("running attack total = %v, want 2 carried over", second[0].Evidence["attack_matches"])
	}
	if second[0].Fingerprint == xss.Fingerprint || !strings.HasPrefix(second[0].Fingerprint, "waf_block|203.0.113.9|") {
		t.Errorf("fingerprints %q / %q", xss.Fingerprint, second[0].Fingerprint)
	}
	if got := c.Poll(now.Add(time.Hour)); len(got) != 0 || len(c.state) != 0 {
		t.Errorf("old windows must be dropped, state = %d", len(c.state))
	}
}

func TestCollector_BurstOfVerdictsIsCritical(t *testing.T) {
	now := time.Date(2026, 10, 27, 10, 0, 0, 0, time.UTC)
	var lines []string
	for i := 0; i < blockedBurst; i++ {
		lines = append(lines, matchLine(now, "203.0.113.9", 949110, ""))
	}
	got := (&Collector{Tail: &fakeTail{batches: [][]string{lines}}}).Poll(now)
	if len(got) != 1 || got[0].Severity != security.SeverityCritical {
		t.Errorf("detections = %+v, want one critical", got)
	}
}

func TestSnippetsNameNothingAfterTheAgent(t *testing.T) {
	c := DefaultConfig()
	for name, text := range map[string]string{"haproxy": c.HAProxySnippet(), "log": c.LogPath, "spoe file": c.SPOEFile} {
		if strings.Contains(strings.ToLower(text), "coraza") {
			t.Errorf("%s shown in the GUI still names the agent: %q", name, text)
		}
	}
}

func TestInstalled_ReadsOnlyLiveLines(t *testing.T) {
	c := DefaultConfig()
	st := Installed("global\n" + c.HAProxySnippet())
	if !st.Backend || !st.Filter {
		t.Errorf("snippet itself = %+v, want backend and filter present", st)
	}
	if st.Blocking || st.DenyOnError {
		t.Errorf("the commented deny line must not count: %+v", st)
	}
	live := Installed("frontend f\n    http-request deny if { var(txn.waf.action) -m str deny }\n    http-request deny deny_status 500 if { var(txn.waf.error) -m int gt 0 }\n")
	if !live.Blocking || !live.DenyOnError {
		t.Errorf("live deny lines = %+v", live)
	}
	if st := Installed(""); st != (InstallState{}) {
		t.Errorf("empty config = %+v", st)
	}
}

func TestSnippetsDoNotNameTheConfigFile(t *testing.T) {
	c := DefaultConfig()
	if strings.Contains(c.HAProxySnippet(), "haproxy.cfg") || strings.Contains(SPOEConfig(), "haproxy.cfg") {
		t.Error("the snippets shown in the GUI must not name the config file")
	}
}

// The connect script carries its own copy of the configuration so it can run
// on the server alone; this keeps it identical to what the page shows.
func TestConnectScriptMatchesTheSnippetsOnThePage(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/connect-waf.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	c := DefaultConfig()
	for name, text := range map[string]string{"spoe": SPOEConfig(), "frontend": c.FrontendLines(), "backend": c.BackendBlock()} {
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !strings.Contains(script, line+"\n") {
				t.Errorf("connect-waf.sh is missing the %s line %q", name, line)
			}
		}
	}
	install, err := os.ReadFile("../../deploy/install-waf-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"bind: " + c.Bind, "-metrics-addr=127.0.0.1:9101", c.LogPath} {
		if !strings.Contains(string(install), want) {
			t.Errorf("install-waf-agent.sh does not contain %q, which the gateway's defaults expect", want)
		}
	}
}

// HAProxy 2.8 rejects the "no option httpchk" and "no option forwardfor" forms.
func TestNothingUsesNoOptionForms(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/connect-waf.sh")
	if err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	for name, text := range map[string]string{"connect-waf.sh": string(raw), "snippet": c.HAProxySnippet(), "backend": c.BackendBlock()} {
		if strings.Contains(text, "no option") {
			t.Errorf("%s uses a 'no option' form, which HAProxy 2.8 rejects for httpchk and forwardfor", name)
		}
	}
}

// The mode switch writes the same deny condition the page documents, and the
// page's own check recognises it as blocking.
func TestModeScriptDenyLineMatchesThePage(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/waf-mode.sh")
	if err != nil {
		t.Fatal(err)
	}
	cond := haproxycfg.WAFDenyCond
	if !strings.Contains(string(raw), "cf_cidrs='"+haproxycfg.CloudflareCIDRs+"'") || !strings.Contains(string(raw), "base='"+haproxycfg.WAFDenyBase+"'") {
		t.Errorf("waf-mode.sh does not use the deny condition %q", cond)
	}
	if !strings.Contains(DefaultConfig().HAProxySnippet(), "#http-request deny deny_status 403 if "+cond) {
		t.Error("the page snippet shows a different deny line than waf-mode.sh writes")
	}
	if st := Installed("frontend f\n        http-request deny deny_status 403 if " + cond + " # haproxy-gui:waf deny\n"); !st.Blocking || st.DenyOnError {
		t.Errorf("the deny line is not read back as blocking: %+v", st)
	}
	if strings.Contains(string(raw), "txn.waf.error") && strings.Contains(string(raw), "deny_status 500") {
		t.Error("waf-mode.sh must never deny on the agent's error (fail-open)")
	}
}

// The agent evaluates a request only when the SPOE message is named
// "coraza-req"; any other name is counted as unknown and silently skipped.
// That cost a whole deployment once, so it is pinned here, along with the
// page not displaying the file that has to carry the name.
func TestSPOEMessageNameTheAgentRequires(t *testing.T) {
	spoe := SPOEConfig()
	for _, want := range []string{"spoe-message coraza-req", "messages coraza-req", "option      var-prefix      waf"} {
		if !strings.Contains(spoe, want) {
			t.Errorf("the SPOE file lacks %q", want)
		}
	}
	page, err := os.ReadFile("../../cmd/haproxy-gui/templates/waf.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(page), ".SPOE}}") || strings.Contains(strings.ToLower(string(page)), "coraza") {
		t.Error("the WAF page must not display the SPOE file or name the agent")
	}
}
