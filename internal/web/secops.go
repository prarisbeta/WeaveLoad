package web

import (
	"html/template"
	"net/http"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/haproxylog"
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
}

// Total is the number of items waiting for someone.
func (a attention) Total() int { return len(a.Pending) + len(a.Alerts) + len(a.Incidents) }

// collectAttention gathers pending policy actions, active alerts and open or
// investigating incidents, each capped at attentionLimit.
func collectAttention(s SecopsStore) (attention, error) {
	var a attention
	pending, err := s.ListPolicyActions("pending", attentionLimit)
	if err != nil {
		return a, err
	}
	a.Pending = pending

	alerts, err := s.ListAlerts()
	if err != nil {
		return a, err
	}
	for _, al := range alerts {
		if al.Status != "active" {
			continue
		}
		a.Alerts = append(a.Alerts, al)
		if len(a.Alerts) == attentionLimit {
			break
		}
	}

	for _, status := range []string{"open", "investigating"} {
		list, _, err := s.ListIncidents(store.IncidentFilter{Status: status, Limit: attentionLimit})
		if err != nil {
			return a, err
		}
		a.Incidents = append(a.Incidents, list...)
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
	renderTemplate(w, h.Templates, "secops.html", struct {
		Chrome
		Attention attention
		CanAck    bool
		CanDecide bool
		AttnTotal int
		Tab       string
	}{
		Chrome:    NewChrome(r, "secops"),
		Attention: a,
		CanAck:    u.Role.Can(store.CapManageIncidents),
		CanDecide: u.Role.Can(store.CapRuntimeControl),
		AttnTotal: a.Total(),
		Tab:       pickTab(r.URL.Query().Get("tab"), a),
	})
}
