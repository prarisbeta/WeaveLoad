package waf

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strings"
	"syscall"
	"time"
)

// scrapeTimeout bounds one status refresh; the WAF page must never hang on
// an agent that is down.
const scrapeTimeout = 3 * time.Second

// Ruleset is one rule set version the agent loaded.
type Ruleset struct {
	Application string `json:"application"`
	Name        string `json:"name"`
	Version     string `json:"version"`
}

// AppStats are one application's counters since the agent started.
type AppStats struct {
	Name         string  `json:"name"`
	Requests     float64 `json:"requests"`
	Transactions float64 `json:"transactions"`
	Denied       float64 `json:"denied"`      // outcome deny, drop, redirect or interrupted
	DetectOnly   float64 `json:"detect_only"` // transactions evaluated in detect-only mode
	Suspicious   float64 `json:"suspicious"`
	RuleMatches  float64 `json:"rule_matches"`
	Errors       float64 `json:"errors"`
}

// Status is a snapshot of the agent. Reachable is false when the agent did
// not answer, with Error saying why; all other fields are then zero.
type Status struct {
	Reachable   bool       `json:"reachable"`
	Healthy     bool       `json:"healthy"`
	Error       string     `json:"error,omitempty"`
	CheckedAt   time.Time  `json:"checked_at"`
	Requests    float64    `json:"requests"`
	Denied      float64    `json:"denied"`
	DetectOnly  float64    `json:"detect_only"`
	RuleMatches float64    `json:"rule_matches"`
	Uncorrelate float64    `json:"uncorrelated_responses"`
	HandleP95   float64    `json:"handle_p95_seconds"` // 0 when unknown
	Apps        []AppStats `json:"apps"`
	Rulesets    []Ruleset  `json:"rulesets"`
}

// SlowHandleSeconds is the p95 SPOE handling time above which the WAF is
// adding noticeable latency to every request.
const SlowHandleSeconds = 0.2

// Warnings lists what an operator should look at, derived from the status.
func (s Status) Warnings() []string {
	var w []string
	if !s.Reachable {
		return []string{"agen WAF tidak terjangkau"}
	}
	if !s.Healthy {
		w = append(w, "endpoint /healthz tidak sehat")
	}
	if s.HandleP95 > SlowHandleSeconds {
		w = append(w, fmt.Sprintf("p95 penanganan SPOE %.0f ms (batas %.0f ms): WAF memperlambat request", s.HandleP95*1000, SlowHandleSeconds*1000))
	}
	if s.Uncorrelate > 0 {
		w = append(w, fmt.Sprintf("%.0f respons tidak terkorelasi: periksa konfigurasi id/response_check di HAProxy", s.Uncorrelate))
	}
	return w
}

// StatusFromMetrics derives a Status from parsed /metrics samples.
func StatusFromMetrics(samples []Sample) Status {
	st := Status{Reachable: true}
	apps := map[string]*AppStats{}
	app := func(name string) *AppStats {
		a := apps[name]
		if a == nil {
			a = &AppStats{Name: name}
			apps[name] = a
		}
		return a
	}
	for _, s := range samples {
		switch s.Name {
		case "coraza_requests_total":
			app(s.Labels["application"]).Requests += s.Value
		case "coraza_transactions_total":
			a := app(s.Labels["application"])
			a.Transactions += s.Value
			switch s.Labels["outcome"] {
			case "deny", "drop", "redirect", "interrupted":
				a.Denied += s.Value
			case "error":
				a.Errors += s.Value
			}
			if s.Labels["mode"] == "detect_only" {
				a.DetectOnly += s.Value
			}
			if s.Labels["suspicious"] == "true" {
				a.Suspicious += s.Value
			}
		case "coraza_rule_matches_total":
			app(s.Labels["application"]).RuleMatches += s.Value
		case "coraza_response_uncorrelated_total":
			st.Uncorrelate += s.Value
		case "coraza_ruleset_info":
			st.Rulesets = append(st.Rulesets, Ruleset{Application: s.Labels["application"], Name: s.Labels["ruleset"], Version: s.Labels["version"]})
		}
	}
	for _, a := range apps {
		st.Apps = append(st.Apps, *a)
		st.Requests += a.Requests
		st.Denied += a.Denied
		st.DetectOnly += a.DetectOnly
		st.RuleMatches += a.RuleMatches
	}
	sort.Slice(st.Apps, func(i, j int) bool { return st.Apps[i].Name < st.Apps[j].Name })
	sort.Slice(st.Rulesets, func(i, j int) bool {
		a, b := st.Rulesets[i], st.Rulesets[j]
		return a.Application+a.Name+a.Version < b.Application+b.Name+b.Version
	})
	if p := quantile(samples, "coraza_handle_spoe_duration_seconds", 0.95, map[string]string{"phase": "request"}); !math.IsNaN(p) {
		st.HandleP95 = p
	}
	return st
}

// describeError turns a failed scrape into a sentence an operator can act
// on, instead of the Go network error ("dial tcp ... connection refused").
func describeError(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "tidak ada proses yang mendengarkan di alamat metrics: agen belum dipasang atau belum berjalan"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return fmt.Sprintf("agen tidak menjawab dalam %d detik", int(scrapeTimeout.Seconds()))
	}
	return "gagal terhubung ke alamat metrics"
}

// Client reads the agent's metrics endpoint.
type Client struct {
	// MetricsURL is the base address given to coraza-spoa --metrics-addr,
	// for example "http://127.0.0.1:9101". Empty means not configured.
	MetricsURL string
	HTTP       *http.Client // optional
	Now        func() time.Time
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Status asks the agent for /healthz and /metrics. It never returns an
// error: an unreachable agent is a Status with Reachable=false.
func (c *Client) Status(ctx context.Context) Status {
	st := Status{CheckedAt: c.now()}
	base := strings.TrimRight(c.MetricsURL, "/")
	if base == "" {
		st.Error = "alamat metrics belum dikonfigurasi"
		return st
	}
	ctx, cancel := context.WithTimeout(ctx, scrapeTimeout)
	defer cancel()
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: scrapeTimeout}
	}

	get := func(path string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, err
		}
		return client.Do(req)
	}
	resp, err := get("/metrics")
	if err != nil {
		st.Error = describeError(err)
		return st
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		st.Error = fmt.Sprintf("/metrics menjawab HTTP %d", resp.StatusCode)
		return st
	}
	st = StatusFromMetrics(ParseProm(resp.Body))
	st.CheckedAt = c.now()
	if h, err := get("/healthz"); err == nil {
		st.Healthy = h.StatusCode == http.StatusOK
		h.Body.Close()
	}
	return st
}
