package web

import (
	"context"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/waf"
)

// WAFSource reads the coraza-spoa agent's status.
type WAFSource interface {
	Status(ctx context.Context) waf.Status
}

// wafRules are the detections that come from the WAF.
var wafRules = []string{"waf_block", "waf_anomaly"}

// wafEvents returns the newest WAF events of the last 7 days, newest first.
func wafEvents(st SecurityStore, limit int) ([]store.SecurityEvent, error) {
	var all []store.SecurityEvent
	for _, rule := range wafRules {
		evs, _, err := st.ListSecurityEvents(store.SecurityFilter{Rule: rule, Since: time.Now().Add(-7 * 24 * time.Hour), Limit: limit})
		if err != nil {
			return nil, err
		}
		all = append(all, evs...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastSeen.After(all[j].LastSeen) })
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

// IntegrationsHandler renders GET /waf: the WAF's live status, its
// recent events, whether HAProxy is wired to it, and the configuration to
// paste when it is not. Gated by CapViewSecurity in routes.go.
type IntegrationsHandler struct {
	WAF       WAFSource // nil when the integration is off
	Config    waf.Config
	Haproxy   interface{ Active() (string, error) } // optional
	Store     SecurityStore
	Sites     func() []string // domains served over HTTPS, to pick where to block; optional
	Templates *template.Template
}

func (h *IntegrationsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data := struct {
		Chrome
		Enabled     bool
		Config      waf.Config
		Status      waf.Status
		Warnings    []string
		Install     waf.InstallState
		InstallKnow bool
		HAProxy     string
		Events      []store.SecurityEvent
		HitRate     string
		CanAdmin    bool
		Connected   bool
		Blocking    bool
		BlockHosts  []string
		Sites       []string
	}{
		Chrome: NewChrome(r, "waf"), Enabled: h.WAF != nil, Config: h.Config,
		HAProxy: h.Config.HAProxySnippet(), CanAdmin: userIsAdmin(r),
	}
	if h.Sites != nil {
		data.Sites = h.Sites()
	}
	if h.WAF != nil {
		data.Status = h.WAF.Status(r.Context())
		// An agent that is down is already the status card's headline; a
		// second red box saying the same thing is noise.
		if data.Status.Reachable {
			data.Warnings = data.Status.Warnings()
		}
		if data.Status.Requests > 0 {
			data.HitRate = strconv.FormatFloat(100*data.Status.Denied/data.Status.Requests, 'f', 2, 64)
		}
	}
	if h.Haproxy != nil {
		if cfg, err := h.Haproxy.Active(); err == nil {
			data.Install, data.InstallKnow = waf.Installed(cfg), true
			data.Connected, data.Blocking = haproxycfg.WAFConnected(cfg) || data.Install.Filter, data.Install.Blocking
			data.BlockHosts = haproxycfg.WAFBlockHosts(cfg)
			if data.Install.DenyOnError {
				data.Warnings = append(data.Warnings, "Konfigurasi HAProxy menolak request saat txn.waf.error: agen yang mati akan membuat semua situs 500. Hapus aturan itu (fail-open).")
			}
		}
	}
	if h.Store != nil {
		if evs, err := wafEvents(h.Store, 25); err == nil {
			data.Events = evs
		}
	}
	renderTemplate(w, h.Templates, "waf.html", data)
}

// APIV1WAFStatusHandler serves GET /api/v1/waf/status.
type APIV1WAFStatusHandler struct {
	WAF     WAFSource
	Config  waf.Config
	Haproxy interface{ Active() (string, error) }
}

func (h *APIV1WAFStatusHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.WAF == nil {
		writeAPIJSON(w, http.StatusOK, APIResponse{Success: true, Data: map[string]any{"enabled": false}})
		return
	}
	st := h.WAF.Status(r.Context())
	out := map[string]any{"enabled": true, "status": st, "warnings": st.Warnings()}
	if h.Haproxy != nil {
		if cfg, err := h.Haproxy.Active(); err == nil {
			out["haproxy"] = waf.Installed(cfg)
		}
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{Success: true, Data: out})
}

// APIV1WAFEventsHandler serves GET /api/v1/waf/events: the newest WAF
// detections (waf_block, waf_anomaly), with the same fields as security
// events.
type APIV1WAFEventsHandler struct {
	Store SecurityStore
}

func (h *APIV1WAFEventsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	limit := clampQueryInt(r.URL.Query().Get("limit"), 25, 1, apiSecurityMaxLimit)
	evs, err := wafEvents(h.Store, limit)
	if err != nil {
		writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read WAF events: " + err.Error()})
		return
	}
	out := make([]wafEventOut, len(evs))
	for i, e := range evs {
		out[i] = wafEventOut{SecurityEvent: e, Outcome: wafOutcome(e.Rule)}
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{Success: true, Data: map[string]any{"events": out}, Meta: map[string]any{"count": len(out)}})
}

// wafEventOut adds the outcome so a reader can tell a request the WAF
// refused from one it only noticed.
type wafEventOut struct {
	store.SecurityEvent
	Outcome string `json:"outcome"` // "blocked" or "detected"
}

func wafOutcome(rule string) string {
	if rule == "waf_block" {
		return "blocked"
	}
	return "detected"
}

// APIV1WAFTopRulesHandler serves GET /api/v1/waf/top-rules: the CRS rule IDs
// seen most often in WAF events of the last 7 days.
type APIV1WAFTopRulesHandler struct {
	Store SecurityStore
}

type wafRuleCount struct {
	RuleID int `json:"rule_id"`
	Hits   int `json:"hits"`
}

func (h *APIV1WAFTopRulesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	limit := clampQueryInt(r.URL.Query().Get("limit"), 10, 1, 50)
	evs, err := wafEvents(h.Store, 200)
	if err != nil {
		writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read WAF events: " + err.Error()})
		return
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{Success: true, Data: map[string]any{"rules": topWAFRules(evs, limit)}})
}

func topWAFRules(evs []store.SecurityEvent, limit int) []wafRuleCount {
	hits := map[int]int{}
	for _, e := range evs {
		list, _ := e.Evidence["rule_ids"].([]any)
		for _, v := range list {
			if f, ok := v.(float64); ok {
				hits[int(f)] += max(e.Count, 1)
			}
		}
		if ints, ok := e.Evidence["rule_ids"].([]int); ok {
			for _, id := range ints {
				hits[id] += max(e.Count, 1)
			}
		}
	}
	out := make([]wafRuleCount, 0, len(hits))
	for id, n := range hits {
		out = append(out, wafRuleCount{RuleID: id, Hits: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].RuleID < out[j].RuleID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
