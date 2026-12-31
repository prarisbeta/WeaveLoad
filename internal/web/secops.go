package web

import (
	"html/template"
	"net/http"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

// attentionLimit caps each list on the Perhatian tab, so a flood of alerts
// cannot make the page slow.
const attentionLimit = 50

// SecopsStore is what the Pusat Keamanan home needs to list.
type SecopsStore interface {
	AlertLister
	PolicyStore
	ListIncidents(filter store.IncidentFilter) ([]store.Incident, int, error)
}

// SecopsHandler renders GET /secops: everything that waits for a decision,
// most urgent first. The other tabs (Kejadian, Insiden, Policy, WAF) keep
// their own pages; this one is the starting point.
type SecopsHandler struct {
	Store     SecopsStore
	Templates *template.Template
	// LogPath is the HAProxy access log. When set, the blocked-IP tab counts
	// how often each blocked IP was refused in the last 24 hours.
	LogPath string
	// Config, when set, lets the blocked-IP tab warn that the blocklist rule is
	// missing from a public frontend.
	Config ConfigStore
	// Policy, when set, tells the pending tab whether the kill switch is on.
	Policy interface{ Config() policy.Config }
	// Blocked, when set, makes the blocked-IP tab count and list every source
	// (blocklist, trap hits, clusters, fake crawlers, WAF), like Selidiki -> IP Diblok.
	Blocked *blocked.Deps
}

// blockedRow is one line of the blocked-IP tab: the block plus the proof from
// the log that HAProxy really refuses the address.
type blockedRow struct {
	store.PolicyAction
	IP         string
	Denied     int       // requests refused with 403 in the last 24 hours
	LastDenied time.Time // zero when none
}

// blockedRows adds the 24-hour refusal count from the log to each block. The
// second result is false when the log could not be read, so the page can say
// "unknown" instead of a misleading zero.
func blockedRows(blocks []store.PolicyAction, logPath string, now time.Time) ([]blockedRow, bool) {
	rows := make([]blockedRow, len(blocks))
	ips := make(map[string]bool, len(blocks))
	for i, b := range blocks {
		rows[i] = blockedRow{PolicyAction: b, IP: haproxylog.CanonicalIP(b.Target)}
		ips[rows[i].IP] = true
	}
	if logPath == "" || len(rows) == 0 {
		return rows, logPath != ""
	}
	counts, err := haproxylog.DeniedCounts(logPath, 403, now.Add(-24*time.Hour), ips)
	if err != nil {
		return rows, false
	}
	for i := range rows {
		c := counts[rows[i].IP]
		rows[i].Denied, rows[i].LastDenied = c.Count, c.Last
	}
	return rows, true
}

// attention is the data behind the Perhatian tab.
type attention struct {
	Pending   []store.PolicyAction
	Alerts    []store.Alert
	Incidents []store.Incident
	// Blocked lists the IPs HAProxy is blocking now because a block_ip policy
	// action ran and has not expired. It is information, not something that
	// waits for a decision, so it does not count in Total.
	Blocked []store.PolicyAction
	// AlertCount and IncidentCount are the true totals; the lists above stop
	// at attentionLimit.
	AlertCount, IncidentCount int
}

// Total is the number of items waiting for someone.
func (a attention) Total() int { return len(a.Pending) + a.AlertCount + a.IncidentCount }

// collectAttention gathers pending policy actions, active alerts and open or
// investigating incidents, each capped at attentionLimit.
func collectAttention(s SecopsStore) (attention, error) {
	var a attention
	pending, err := s.ListPolicyActions("pending", attentionLimit)
	if err != nil {
		return a, err
	}
	a.Pending = pending

	a.Alerts, err = s.ListActiveAlerts(attentionLimit)
	if err != nil {
		return a, err
	}

	a.AlertCount, err = s.CountActiveAlerts()
	if err != nil {
		return a, err
	}

	for _, status := range []string{"open", "investigating"} {
		list, total, err := s.ListIncidents(store.IncidentFilter{Status: status, Limit: attentionLimit})
		if err != nil {
			return a, err
		}
		a.Incidents = append(a.Incidents, list...)
		a.IncidentCount += total
	}
	if len(a.Incidents) > attentionLimit {
		a.Incidents = a.Incidents[:attentionLimit]
	}

	executed, err := s.ListPolicyActions("executed", 500)
	if err != nil {
		return a, err
	}
	a.Blocked = activeBlocks(executed, time.Now())
	return a, nil
}

// activeBlocks keeps the block_ip actions still in force at now, newest first,
// one per IP (the newest action for an IP wins).
func activeBlocks(executed []store.PolicyAction, now time.Time) []store.PolicyAction {
	seen := map[string]bool{}
	var out []store.PolicyAction
	for _, p := range executed {
		if p.Type != "block_ip" || (p.ExpiresAt != nil && !p.ExpiresAt.After(now)) {
			continue
		}
		key := haproxylog.CanonicalIP(p.Target)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

// frontendAttacks counts the attack events of the last 24 hours per frontend,
// busiest first. It is best effort: a store that cannot list events, or a
// failure while listing, gives an empty list rather than breaking the page.
func frontendAttacks(s any, now time.Time) []frontendRow {
	src, ok := s.(blocked.Events)
	if !ok {
		return nil
	}
	var events []store.SecurityEvent
	for _, rule := range attackRules {
		evs, _, err := src.ListSecurityEvents(store.SecurityFilter{Rule: rule, Since: now.Add(-24 * time.Hour), Limit: 500})
		if err != nil {
			return nil
		}
		events = append(events, evs...)
	}
	rows := frontendRows(events)
	if len(rows) > 6 {
		rows = rows[:6]
	}
	return rows
}

// otherBlocks keeps the entries that no executed policy block explains: trap
// hits, clusters, fake crawlers, WAF verdicts and blocklist lines.
func otherBlocks(all []blocked.Entry) []blocked.Entry {
	var out []blocked.Entry
	for _, e := range all {
		if !containsStr(e.Sources, blocked.SourcePolicy) {
			out = append(out, e)
		}
	}
	return out
}

// pickTab returns the requested tab, or the first one with something in it.
func pickTab(want string, a attention) string {
	switch want {
	case "pending", "alerts", "incidents", "blocked":
		return want
	}
	switch {
	case len(a.Pending) > 0:
		return "pending"
	case len(a.Alerts) > 0:
		return "alerts"
	case len(a.Incidents) > 0:
		return "incidents"
	}
	return "blocked"
}

func (h *SecopsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a, err := collectAttention(h.Store)
	if err != nil {
		http.Error(w, "failed to load attention items: "+err.Error(), http.StatusInternalServerError)
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	tab := pickTab(r.URL.Query().Get("tab"), a)
	var blockedRowsOut []blockedRow
	logOK := false
	var gaps, fpGaps, trGaps []string
	if tab == "blocked" { // the log scan only runs when someone looks at this tab
		blockedRowsOut, logOK = blockedRows(a.Blocked, h.LogPath, time.Now())
		gaps = blocklistGaps(h.Config)
		fpGaps = fingerprintGaps(h.Config)
		trGaps = trapGaps(h.Config)
	}
	var others []blocked.Entry
	blockedCount := len(a.Blocked)
	if h.Blocked != nil {
		all := blocked.Collect(*h.Blocked, blocked.Query{}, time.Now())
		blockedCount = len(all)
		others = otherBlocks(all)
	}
	trend := securityTrend(h.Store, time.Now())
	renderTemplate(w, h.Templates, "secops.html", struct {
		Chrome
		Attention     attention
		CanAck        bool
		CanDecide     bool
		PendingReturn string
		AttnTotal     int
		Tab           string
		Blocked       []blockedRow
		LogOK         bool
		Notice        string
		Gaps          []string
		FPGaps        []string
		TrapGaps      []string
		CanConfig     bool
		KillSwitch    bool
		WAFState      string
		Frontends     []frontendRow
		BlockedAll    int
		OtherBlocks   []blocked.Entry
		Trend         requestChart
		Tiles         secopsTiles
		Recent        []store.Alert
	}{
		Chrome:        NewChrome(r, "secops"),
		Attention:     a,
		CanAck:        u.Role.Can(store.CapManageIncidents),
		CanDecide:     u.Role.Can(store.CapRuntimeControl),
		PendingReturn: "/secops?tab=pending",
		AttnTotal:     a.Total(),
		Tab:           tab,
		Blocked:       blockedRowsOut,
		LogOK:         logOK,
		Notice:        takeFlash(w, r),
		Gaps:          gaps,
		FPGaps:        fpGaps,
		TrapGaps:      trGaps,
		CanConfig:     u.Role.Can(store.CapManageConfig),
		KillSwitch:    h.Policy != nil && h.Policy.Config().KillSwitch,
		WAFState:      wafState(h.Config),
		Frontends:     frontendAttacks(h.Store, time.Now()),
		BlockedAll:    blockedCount,
		OtherBlocks:   others,
		Trend:         trend,
		Tiles:         secopsTiles{Alerts: a.AlertCount, Incidents: a.IncidentCount, Blocked: blockedCount, Events: trend.Total},
		Recent:        recentAlerts(a, recentAlertsLimit),
	})
}

// secopsTiles are the headline counts above the Pusat Keamanan tabs.
type secopsTiles struct {
	Alerts    int
	Incidents int
	Blocked   int
	Events    int // security events in the last 24 hours
}

// recentAlertsLimit caps the "Peringatan terbaru" panel.
const recentAlertsLimit = 5

// recentAlerts returns at most n active alerts, in the order the store lists
// them. It never returns more than the attention list holds.
func recentAlerts(a attention, n int) []store.Alert {
	if len(a.Alerts) <= n {
		return a.Alerts
	}
	return a.Alerts[:n]
}

// securityTrend draws the last 24 hours of security events, one point per
// hour. It stays empty when the store cannot list events.
func securityTrend(s any, now time.Time) requestChart {
	src, ok := s.(blocked.Events)
	if !ok {
		return requestChart{}
	}
	evs, _, err := src.ListSecurityEvents(store.SecurityFilter{Since: now.Add(-24 * time.Hour), Limit: 5000})
	if err != nil {
		return requestChart{}
	}
	return chartFromCounts(eventTrend(evs, now, 24))
}
