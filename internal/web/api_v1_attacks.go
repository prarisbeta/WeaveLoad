package web

import (
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

// attackRules are the detections that describe coordinated or targeted
// activity rather than a single IP's noise.
var attackRules = []string{blocked.SourceTrap, blocked.SourceCluster, blocked.SourceCrawler, blocked.SourceWAF}

// APIV1AttacksHandler serves the read-only attack views the MCP tools use.
// Kind selects the view: "clusters", "frontends" or "crawlers".
type APIV1AttacksHandler struct {
	Kind   string
	Events blocked.Events
}

func (h *APIV1AttacksHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	since, ok := parseSinceParam(r.URL.Query().Get("since"))
	if !ok {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "since must be 1h, 24h or 7d"})
		return
	}
	frontendFilter := r.URL.Query().Get("frontend")
	rules := attackRules
	switch h.Kind {
	case "clusters":
		rules = []string{blocked.SourceCluster}
	case "crawlers":
		rules = []string{blocked.SourceCrawler}
	}
	var events []store.SecurityEvent
	for _, rule := range rules {
		evs, _, err := h.Events.ListSecurityEvents(store.SecurityFilter{Rule: rule, Since: since, Limit: 500})
		if err != nil {
			writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read events: " + err.Error()})
			return
		}
		events = append(events, evs...)
	}
	sort.Slice(events, func(i, j int) bool { return events[i].LastSeen.After(events[j].LastSeen) })

	var data any
	switch h.Kind {
	case "clusters":
		data = clusterRows(events, frontendFilter)
	case "frontends":
		data = frontendRows(events)
	case "crawlers":
		data = crawlerRows(events, frontendFilter)
	default:
		writeAPIJSON(w, http.StatusNotFound, APIResponse{Error: "unknown attack view"})
		return
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{Data: data})
}

// parseSinceParam accepts "", 1h, 24h or 7d; ok is false for anything else.
func parseSinceParam(v string) (time.Time, bool) {
	switch v {
	case "":
		return time.Time{}, true
	case "1h", "24h", "7d":
		return sinceFromQuery(v), true
	}
	return time.Time{}, false
}

type clusterRow struct {
	Key       string   `json:"key"`
	Severity  string   `json:"severity"`
	Requests  int      `json:"requests"`
	Frontends []string `json:"frontends"`
	Members   int      `json:"members"`
	LastSeen  string   `json:"last_seen"`
}

func clusterRows(events []store.SecurityEvent, frontend string) []clusterRow {
	out := []clusterRow{}
	for _, ev := range events {
		fronts := evidenceAllStrings(ev.Evidence, "frontends", "frontend")
		if frontend != "" && !containsStr(fronts, frontend) {
			continue
		}
		out = append(out, clusterRow{
			Key: ev.Subject, Severity: ev.Severity, Requests: intEvidence(ev.Evidence, "requests"),
			Frontends: fronts, Members: len(evidenceAllStrings(ev.Evidence, "members")),
			LastSeen: ev.LastSeen.UTC().Format(time.RFC3339),
		})
	}
	return out
}

type frontendRow struct {
	Frontend string   `json:"frontend"`
	Events   int      `json:"events"`
	Rules    []string `json:"rules"`
}

func frontendRows(events []store.SecurityEvent) []frontendRow {
	by := map[string]*frontendRow{}
	for _, ev := range events {
		for _, f := range evidenceAllStrings(ev.Evidence, "frontends", "frontend") {
			row := by[f]
			if row == nil {
				row = &frontendRow{Frontend: f}
				by[f] = row
			}
			row.Events++
			if !containsStr(row.Rules, ev.Rule) {
				row.Rules = append(row.Rules, ev.Rule)
			}
		}
	}
	out := []frontendRow{}
	for _, r := range by {
		sort.Strings(r.Rules)
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Events > out[j].Events })
	return out
}

type crawlerRow struct {
	IP        string `json:"ip"`
	Claimed   string `json:"claimed"`
	UserAgent string `json:"user_agent"`
	Hits      int    `json:"hits"`
	LastSeen  string `json:"last_seen"`
}

func crawlerRows(events []store.SecurityEvent, frontend string) []crawlerRow {
	out := []crawlerRow{}
	for _, ev := range events {
		if frontend != "" && !containsStr(evidenceAllStrings(ev.Evidence, "frontends", "frontend"), frontend) {
			continue
		}
		claimed, _ := ev.Evidence["claimed"].(string)
		ua, _ := ev.Evidence["user_agent"].(string)
		out = append(out, crawlerRow{
			IP: ev.Subject, Claimed: claimed, UserAgent: ua, Hits: ev.Count,
			LastSeen: ev.LastSeen.UTC().Format(time.RFC3339),
		})
	}
	return out
}

// APIV1BlockedIPHandler serves GET /api/v1/blocked/{ip}: why one IP is
// refused, with every source that names it. 404 when nothing does.
type APIV1BlockedIPHandler struct {
	Deps blocked.Deps
}

func (h *APIV1BlockedIPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PathValue("ip"))
	if net.ParseIP(haproxylog.CanonicalIP(ip)) == nil {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "a valid IP address is required"})
		return
	}
	ip = haproxylog.CanonicalIP(ip)
	for _, e := range blocked.Collect(h.Deps, blocked.Query{}, time.Now()) {
		if e.Target == ip {
			writeAPIJSON(w, http.StatusOK, APIResponse{Data: e})
			return
		}
	}
	writeAPIJSON(w, http.StatusNotFound, APIResponse{Error: "IP is not refused by any source"})
}

func evidenceAllStrings(ev map[string]any, keys ...string) []string {
	var out []string
	for _, k := range keys {
		switch v := ev[k].(type) {
		case string:
			if v != "" && !containsStr(out, v) {
				out = append(out, v)
			}
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok && s != "" && !containsStr(out, s) {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func intEvidence(ev map[string]any, key string) int {
	switch v := ev[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// APIV1ClusterProposeHandler serves POST /api/v1/attacks/clusters/propose,
// behind the MCP propose_block_cluster tool. It turns one detected cluster
// into block proposals: a fingerprint cluster one per member, a network
// cluster one CIDR block. ASN clusters are refused. Whatever the configured
// mode, the actions only ever wait for a human (MaxMode propose).
type APIV1ClusterProposeHandler struct {
	Events blocked.Events
	Policy PolicyEngine
}

func (h *APIV1ClusterProposeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ClusterID string `json:"cluster_id"`
		Reason    string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxProposalBody)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.ClusterID) == "" || strings.TrimSpace(in.Reason) == "" {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "body must be JSON with cluster_id and reason"})
		return
	}
	if h.Policy == nil {
		writeAPIJSON(w, http.StatusServiceUnavailable, APIResponse{Error: "policy engine is not enabled"})
		return
	}
	evs, _, err := h.Events.ListSecurityEvents(store.SecurityFilter{Rule: blocked.SourceCluster, Since: sinceFromQuery("7d"), Limit: 500})
	if err != nil {
		writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read events: " + err.Error()})
		return
	}
	var ev *store.SecurityEvent
	for i := range evs {
		if evs[i].Subject == in.ClusterID {
			ev = &evs[i]
			break
		}
	}
	if ev == nil {
		writeAPIJSON(w, http.StatusNotFound, APIResponse{Error: "no such cluster in the last 7 days"})
		return
	}
	kind, _ := ev.Evidence["kind"].(string)
	if blockable, _ := ev.Evidence["blockable"].(bool); !blockable {
		writeAPIJSON(w, http.StatusUnprocessableEntity, APIResponse{Error: "this cluster cannot be blocked (ASN groups never are)"})
		return
	}
	var targets []string
	switch kind {
	case "net":
		targets = []string{strings.TrimPrefix(ev.Subject, "net:")}
	case "fp":
		targets = evidenceAllStrings(ev.Evidence, "members")
	default:
		writeAPIJSON(w, http.StatusUnprocessableEntity, APIResponse{Error: "unsupported cluster kind " + kind})
		return
	}

	u, _ := auth.UserFromContext(r.Context())
	source := "api:" + u.Email
	if t, ok := auth.APITokenFromContext(r.Context()); ok {
		source = "api:" + t.Name
	}
	var proposed []int64
	var refused []string
	for _, target := range targets {
		rec, d, err := h.Policy.Submit(policy.Action{
			Type: policy.BlockIP, Target: target, Reason: strings.TrimSpace(in.Reason),
			Evidence: "cluster " + in.ClusterID, Source: source, MaxMode: policy.ModePropose,
		})
		if err != nil || !d.Allowed {
			refused = append(refused, target)
			continue
		}
		proposed = append(proposed, rec.ID)
	}
	writeAPIJSON(w, http.StatusCreated, APIResponse{Success: true, Data: map[string]any{
		"cluster_id": in.ClusterID, "proposed_action_ids": proposed, "refused_targets": refused,
	}})
}
