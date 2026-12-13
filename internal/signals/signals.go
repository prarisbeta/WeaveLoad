// Package signals connects the gateway's modules. Security detections,
// Policy Engine outcomes and canary rollbacks all pass through one Hub,
// which turns them into alerts (once per thing, linked to the event, policy
// action and incident they concern), notifications, and — for blocks the
// engine ran on its own — an incident, so nothing that happens in one module
// is invisible in the others.
package signals

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/notify"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/store"
)

// Store is the persistence the Hub needs; *store.Store satisfies it.
type Store interface {
	UpsertAlert(store.Alert) (store.Alert, bool, error)
	AckAlertsForPolicyAction(policyActionID int64, by string) error
	GetSecurityEvent(id int64) (store.SecurityEvent, error)
	FindOpenIncidentForSubject(subject string) (int64, error)
	CreateIncident(inc store.Incident, eventIDs []int64) (int64, error)
	LinkEventsToIncident(incidentID int64, eventIDs []int64) error
	SetPolicyActionIncident(policyActionID, incidentID int64) error
	Record(store.AuditEntry) error
}

// Notifier is the slice of *notify.Notifier the Hub uses.
type Notifier interface {
	Notify(notify.Notice)
}

// Hub implements policy.Observer and the security runner's signal sink.
type Hub struct {
	Store    Store
	Notifier Notifier         // optional
	Now      func() time.Time // optional, for tests
}

func (h *Hub) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// alertSeverity reports whether a detection severity deserves an alert.
func alertSeverity(sev string) bool { return sev == "high" || sev == "critical" }

// SecurityEvent raises one alert per event and severity for high and
// critical detections. It is called on every upsert; repeats are free.
func (h *Hub) SecurityEvent(ev store.SecurityEvent) {
	if ev.ID <= 0 || !alertSeverity(ev.Severity) {
		return
	}
	subject := haproxylog.CanonicalIP(ev.Subject)
	msg := fmt.Sprintf("%s pada %s %s, %d kejadian", ev.Rule, ev.SubjectType, subject, ev.Count)
	if ev.Pool != "" {
		msg += " (pool " + ev.Pool + ")"
	}
	var incidentID int64
	if ev.IncidentID != nil {
		incidentID = *ev.IncidentID
	}
	frontend, _ := ev.Evidence["frontend"].(string)
	host, _ := ev.Evidence["host"].(string)
	h.raiseWhere(store.Alert{
		Rule: "security:" + ev.Rule, Severity: ev.Severity, Subject: subject, Message: msg,
		EventID: ev.ID, IncidentID: incidentID,
		Fingerprint: fmt.Sprintf("secev:%d:%s", ev.ID, ev.Severity),
	}, ev.Evidence, notify.Notice{Frontend: frontend, Host: host, Pool: ev.Pool, Kind: ev.Rule})
}

// policyAlert is how each policy status is reported.
var policyAlert = map[string]struct {
	severity string
	text     string
}{
	"pending":  {"high", "menunggu persetujuan operator"},
	"executed": {"high", "dijalankan"},
	"failed":   {"critical", "gagal dijalankan"},
	"shadow":   {"medium", "mode shadow: dicatat, tidak dijalankan"},
	"rejected": {"low", "ditolak operator"},
	"expired":  {"low", "dicabut"},
	"lapsed":   {"low", "tidak diputuskan sampai batas waktu"},
}

// PolicyAction reports one status an action reached. Leaving "pending"
// acknowledges the alerts that asked for a decision, and a block the engine
// ran by itself opens (or joins) an incident for the target.
func (h *Hub) PolicyAction(rec store.PolicyAction) {
	pa, ok := policyAlert[rec.Status]
	if !ok {
		return
	}
	actor := rec.DecidedBy
	if actor == "" {
		actor = "policy-engine"
	}
	if rec.Status != "pending" && rec.Status != "shadow" {
		if err := h.Store.AckAlertsForPolicyAction(rec.ID, actor); err != nil {
			log.Printf("signals: %v", err)
		}
	}
	// A proposal nobody decided only clears its alerts; a new alert about it
	// would bring back the noise the expiry exists to remove.
	if rec.Status == "lapsed" {
		return
	}
	incidentID := rec.IncidentID
	// DecidedBy is the source itself only when the engine ran the action on
	// its own; a human approval of the same proposal opens no incident.
	if rec.Status == "executed" && (strings.HasPrefix(rec.DecidedBy, "auto:") || strings.HasPrefix(rec.DecidedBy, "rule:")) && incidentID == 0 {
		incidentID = h.incidentForAutoBlock(rec)
	}

	target := haproxylog.CanonicalIP(rec.Target)
	msg := fmt.Sprintf("%s %s %s", rec.Type, target, pa.text)
	if rec.DecidedBy != "" && rec.Status != "pending" {
		msg += " oleh " + rec.DecidedBy
	}
	if rec.Reason != "" {
		msg += ". Alasan: " + rec.Reason
	}
	if rec.Status == "failed" || rec.Status == "expired" {
		msg += ". " + rec.Result
	}
	h.raise(store.Alert{
		Rule: "policy:" + rec.Status, Severity: pa.severity, Subject: target, Message: msg,
		EventID: rec.EventID, PolicyActionID: rec.ID, IncidentID: incidentID,
		Fingerprint: fmt.Sprintf("pa:%d:%s", rec.ID, rec.Status),
	}, nil)
}

// duplicateReason is the refusal that only means "already handled".
const duplicateReason = "an identical action is already pending or in force"

// PolicyRefused records a request the engine turned down, which otherwise
// leaves no trace: one alert and audit entry per action, target and day.
func (h *Hub) PolicyRefused(a policy.Action, d policy.Decision) {
	reasons := make([]string, 0, len(d.Reasons))
	for _, r := range d.Reasons {
		if r != duplicateReason {
			reasons = append(reasons, r)
		}
	}
	if len(reasons) == 0 {
		return // already pending or in force: nothing new to report
	}
	target := haproxylog.CanonicalIP(a.Target)
	why := strings.Join(reasons, "; ")
	alert, created := h.raise(store.Alert{
		Rule: "policy:refused", Severity: "medium", Subject: target,
		Message:     fmt.Sprintf("%s %s ditolak Policy Engine (%s). Permintaan: %s", a.Type, target, why, a.Reason),
		EventID:     a.EventID,
		Fingerprint: fmt.Sprintf("refused:%s:%s:%s", a.Type, target, h.now().UTC().Format("2006-01-02")),
	}, nil)
	if created {
		_ = h.Store.Record(store.AuditEntry{
			UserEmail: a.Source, Action: "policy.refused", Target: string(a.Type) + " " + target,
			Detail: fmt.Sprintf("%s (alert #%d)", why, alert.ID),
		})
	}
}

// Raise records a free-standing alert (no dedupe) and notifies, for sources
// such as the config canary.
func (h *Hub) Raise(rule, severity, subject, message string) {
	h.raise(store.Alert{Rule: rule, Severity: severity, Subject: subject, Message: message}, nil)
}

// raise stores a and, when it is new, sends a notification.
func (h *Hub) raise(a store.Alert, evidence map[string]any) (store.Alert, bool) {
	return h.raiseWhere(a, evidence, notify.Notice{})
}

// raiseWhere is raise for an alert that knows where the traffic went: the
// frontend, host and pool in where are copied onto the notice it sends.
func (h *Hub) raiseWhere(a store.Alert, evidence map[string]any, where notify.Notice) (store.Alert, bool) {
	saved, created, err := h.Store.UpsertAlert(a)
	if err != nil {
		log.Printf("signals: alert %s %s: %v", a.Rule, a.Subject, err)
		return a, false
	}
	if created && h.Notifier != nil {
		detail := a.Message
		if len(evidence) > 0 {
			if b, err := json.Marshal(evidence); err == nil {
				detail += "\n" + string(b)
			}
		}
		h.Notifier.Notify(notify.Notice{
			Severity: a.Severity, Title: a.Rule + " " + a.Subject, Detail: detail, At: h.now(),
			Frontend: where.Frontend, Host: where.Host, Pool: where.Pool, Kind: where.Kind,
		})
	}
	return saved, created
}

// incidentForAutoBlock links an automatically executed block to the open
// incident for its target, or opens one, and returns the incident id (0 if
// that failed).
func (h *Hub) incidentForAutoBlock(rec store.PolicyAction) int64 {
	subject := haproxylog.CanonicalIP(rec.Target)
	var eventIDs []int64
	severity, rule := "high", strings.TrimPrefix(strings.TrimPrefix(rec.Source, "auto:"), "rule:")
	if rec.EventID > 0 {
		eventIDs = []int64{rec.EventID}
		if ev, err := h.Store.GetSecurityEvent(rec.EventID); err == nil {
			severity, rule = ev.Severity, ev.Rule
			if ev.IncidentID != nil {
				h.linkPolicy(rec.ID, *ev.IncidentID)
				return *ev.IncidentID
			}
		}
	}

	id, err := h.Store.FindOpenIncidentForSubject(subject)
	switch {
	case err == nil:
		if len(eventIDs) > 0 {
			if err := h.Store.LinkEventsToIncident(id, eventIDs); err != nil {
				log.Printf("signals: link event to incident #%d: %v", id, err)
			}
		}
	case err == store.ErrNotFound:
		now := h.now()
		id, err = h.Store.CreateIncident(store.Incident{
			Title:    fmt.Sprintf("Auto-block %s (%s)", subject, rule),
			Severity: severity, Status: "open",
			Summary:   fmt.Sprintf("Policy Engine memblokir %s secara otomatis. Alasan: %s", subject, rec.Reason),
			CreatedAt: now, UpdatedAt: now,
		}, eventIDs)
		if err != nil {
			log.Printf("signals: open incident for auto-block %s: %v", subject, err)
			return 0
		}
	default:
		log.Printf("signals: %v", err)
		return 0
	}
	h.linkPolicy(rec.ID, id)
	return id
}

func (h *Hub) linkPolicy(policyActionID, incidentID int64) {
	if err := h.Store.SetPolicyActionIncident(policyActionID, incidentID); err != nil {
		log.Printf("signals: %v", err)
	}
}
