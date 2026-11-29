package web

import (
	"html/template"
	"net/http"

	"haproxy-gui/internal/auth"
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
	return a, nil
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
	}{
		Chrome:    NewChrome(r, "secops"),
		Attention: a,
		CanAck:    u.Role.Can(store.CapManageIncidents),
		CanDecide: u.Role.Can(store.CapRuntimeControl),
		AttnTotal: a.Total(),
	})
}
