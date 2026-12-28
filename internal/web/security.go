package web

import (
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/threatintel"
)

// SecurityStore is the subset of *store.Store the security pages need.
type SecurityStore interface {
	ListSecurityEvents(store.SecurityFilter) ([]store.SecurityEvent, int, error)
	GetSecurityEvent(id int64) (store.SecurityEvent, error)
	SetSecurityEventStatus(id int64, status, actor string) error
	GetIPRisk(ip string) (store.IPRisk, error)
	ListTopRisk(n int) ([]store.IPRisk, error)
}

// securityEventsPageSize bounds how many rows one page of the events list
// shows, so a busy deployment's event table stays fast to render.
const securityEventsPageSize = 50

// validRules/validSeverities/validStatuses are the only values the filter
// form on the security page may submit — anything else is rejected with a
// 400 rather than silently passed through to SQL.
var validSecurityRules = map[string]bool{
	"": true, "brute_force": true, "rate_anomaly": true, "path_scan": true,
	"sensitive_probe": true, "http_abuse": true, "backend_abuse": true, "rate_limited": true, "threat_intel": true, "known_bad_ip": true, "traffic_anomaly": true, "waf_block": true, "waf_anomaly": true,
}
var validSecuritySeverities = map[string]bool{"": true, "low": true, "medium": true, "high": true, "critical": true}
var validSecurityStatuses = map[string]bool{"": true, "open": true, "acknowledged": true, "dismissed": true, "escalated": true}

// SecurityHandler renders the security events list with optional filters,
// alongside a "top risk IPs" sidebar. Gated by CapViewSecurity in routes.go.
type SecurityHandler struct {
	Store     SecurityStore
	Templates *template.Template
	// Intel and Geo, when set, add each IP's country, ASN and ISP. Neither
	// makes a network call from here.
	Intel IntelPeeker
	Geo   GeoLocator
	// Whitelist, when set, shows and edits the IPs detectors ignore.
	Whitelist WhitelistManager
}

func (h *SecurityHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rule, severity, status := q.Get("rule"), q.Get("severity"), q.Get("status")
	if !validSecurityRules[rule] || !validSecuritySeverities[severity] || !validSecurityStatuses[status] {
		http.Error(w, "invalid filter value", http.StatusBadRequest)
		return
	}
	subject := haproxylog.CanonicalIP(q.Get("ip"))
	if subject != "" && net.ParseIP(subject) == nil {
		http.Error(w, "invalid ip filter", http.StatusBadRequest)
		return
	}
	page := 1
	if v := q.Get("page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			page = n
		}
	}
	since := sinceFromQuery(q.Get("since"))

	events, total, err := h.Store.ListSecurityEvents(store.SecurityFilter{
		Rule: rule, Severity: severity, Status: status, Subject: subject,
		Since: since, Limit: securityEventsPageSize, Offset: (page - 1) * securityEventsPageSize,
	})
	if err != nil {
		http.Error(w, "failed to load security events: "+err.Error(), http.StatusInternalServerError)
		return
	}
	topRisk, err := h.Store.ListTopRisk(10)
	if err != nil {
		http.Error(w, "failed to load risk profiles: "+err.Error(), http.StatusInternalServerError)
		return
	}

	data := struct {
		Chrome
		Events            []store.SecurityEvent
		TopRisk           []store.IPRisk
		Total             int
		Page              int
		PageSize          int
		Rule, Severity    string
		Status, IP, Since string
		Geo               map[string]IPGeo
		GeoCredit         string
		Whitelist         []string
		CanManageWL       bool
		WLNotice          string
	}{
		Chrome: NewChrome(r, "security"), Events: events, TopRisk: topRisk,
		Total: total, Page: page, PageSize: securityEventsPageSize,
		Rule: rule, Severity: severity, Status: status, IP: subject, Since: q.Get("since"),
		Geo: ipGeoFor(h.Geo, h.Intel, events, topRisk), GeoCredit: geoCredit(h.Geo),
		Whitelist: wlEntries(h.Whitelist), CanManageWL: h.Whitelist != nil && canManageSettings(r),
		WLNotice: whitelistNotice(q.Get("wl")),
	}

	name := "security.html"
	if r.Header.Get("HX-Request") == "true" {
		name = "security_table.html"
	}
	renderTemplate(w, h.Templates, name, data)
}

// WhitelistManager is the slice of *security.Whitelist the web layer uses.
type WhitelistManager interface {
	Entries() []string
	Save(entries []string) error
}

func wlEntries(m WhitelistManager) []string {
	if m == nil {
		return nil
	}
	return m.Entries()
}

func canManageSettings(r *http.Request) bool {
	u, ok := auth.UserFromContext(r.Context())
	return ok && u.Role.Can(store.CapManageSettings)
}

func whitelistNotice(code string) string {
	switch code {
	case "saved":
		return "Daftar pengecualian disimpan. Berlaku untuk deteksi berikutnya."
	case "invalid":
		return "Gagal: ada entri yang bukan IP atau CIDR yang valid. Tidak ada yang diubah."
	}
	return ""
}

// SecurityWhitelistAction handles POST /api/security/whitelist.
type SecurityWhitelistAction struct {
	Whitelist WhitelistManager
	Audit     AuditRecorder
}

func (h *SecurityWhitelistAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Whitelist == nil {
		http.Error(w, "whitelist not available", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	entries := strings.FieldsFunc(r.FormValue("entries"), func(c rune) bool {
		return c == 10 || c == 13 || c == 9 || c == ',' || c == ' '
	})
	code := "saved"
	if err := h.Whitelist.Save(entries); err != nil {
		code = "invalid"
	} else {
		u, _ := auth.UserFromContext(r.Context())
		_ = h.Audit.Record(store.AuditEntry{
			UserEmail: u.Email, RemoteIP: clientIP(r), Action: "security.whitelist",
			Detail: fmt.Sprintf("Whitelist deteksi diperbarui: %d entri", len(entries)),
		})
	}
	http.Redirect(w, r, "/security/engine?wl="+code, http.StatusSeeOther)
}

func sinceFromQuery(v string) time.Time {
	switch v {
	case "1h":
		return time.Now().Add(-time.Hour)
	case "24h", "":
		return time.Now().Add(-24 * time.Hour)
	case "7d":
		return time.Now().Add(-7 * 24 * time.Hour)
	default:
		return time.Now().Add(-24 * time.Hour)
	}
}

// SecurityEventDetail renders one event: its evidence, and the risk profile
// of its subject when the subject is an IP.
type SecurityEventDetail struct {
	Store     SecurityStore
	Templates *template.Template
}

func (h *SecurityEventDetail) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid event id", http.StatusBadRequest)
		return
	}
	ev, err := h.Store.GetSecurityEvent(id)
	if err != nil {
		if err == store.ErrNotFound {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to load event: "+err.Error(), http.StatusInternalServerError)
		return
	}

	var risk store.IPRisk
	if ev.SubjectType == "ip" {
		risk, _ = h.Store.GetIPRisk(ev.Subject) // best-effort; zero value renders as "unknown"
	}

	renderTemplate(w, h.Templates, "security_event.html", struct {
		Chrome
		Event store.SecurityEvent
		Risk  store.IPRisk
	}{Chrome: NewChrome(r, "security"), Event: ev, Risk: risk})
}

// SecurityIPHandler renders one IP's risk profile plus every event
// recorded against it.
type SecurityIPHandler struct {
	Store     SecurityStore
	Templates *template.Template
	// Intel, when set, adds feed and reputation data to the page; Geo adds
	// country and ASN. Neither makes a network call from here.
	Intel IntelPeeker
	Geo   GeoLocator
}

// IntelPeeker looks an IP up in already-loaded threat intelligence.
type IntelPeeker interface {
	Peek(ip string) threatintel.Result
}

func (h *SecurityIPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := haproxylog.CanonicalIP(r.PathValue("ip"))
	if net.ParseIP(ip) == nil {
		http.Error(w, "invalid ip", http.StatusBadRequest)
		return
	}
	risk, err := h.Store.GetIPRisk(ip)
	if err != nil && err != store.ErrNotFound {
		http.Error(w, "failed to load risk profile: "+err.Error(), http.StatusInternalServerError)
		return
	}
	events, total, err := h.Store.ListSecurityEvents(store.SecurityFilter{Subject: ip, Limit: 200})
	if err != nil {
		http.Error(w, "failed to load events: "+err.Error(), http.StatusInternalServerError)
		return
	}

	var intel threatintel.Result
	if h.Intel != nil {
		intel = h.Intel.Peek(ip)
	}
	renderTemplate(w, h.Templates, "security_ip.html", struct {
		Chrome
		IP        string
		Risk      store.IPRisk
		Events    []store.SecurityEvent
		Total     int
		Intel     threatintel.Result
		HasIntel  bool
		GeoInfo   IPGeo
		GeoCredit string
	}{Chrome: NewChrome(r, "security"), IP: ip, Risk: risk, Events: events, Total: total, Intel: intel, HasIntel: h.Intel != nil,
		GeoInfo: lookupGeo(h.Geo, h.Intel, ip), GeoCredit: geoCredit(h.Geo)})
}

// escalationStore is what escalating an event into an incident needs;
// *store.Store satisfies it. A store without it escalates the status only.
type escalationStore interface {
	FindOpenIncidentForSubject(subject string) (int64, error)
	CreateIncident(inc store.Incident, eventIDs []int64) (int64, error)
	LinkEventsToIncident(incidentID int64, eventIDs []int64) error
}

// escalateToIncident puts event id into an incident: the one it is already
// in, the open incident for the same subject, or a new one. It reports the
// incident id and whether there is one.
func (h *SecurityEventStatusAction) escalateToIncident(id int64, actor string) (int64, bool) {
	es, ok := h.Store.(escalationStore)
	if !ok {
		return 0, false
	}
	ev, err := h.Store.GetSecurityEvent(id)
	if err != nil {
		return 0, false
	}
	if ev.IncidentID != nil {
		return *ev.IncidentID, true
	}
	if incID, err := es.FindOpenIncidentForSubject(ev.Subject); err == nil {
		if err := es.LinkEventsToIncident(incID, []int64{id}); err != nil {
			return 0, false
		}
		return incID, true
	}
	now := time.Now()
	incID, err := es.CreateIncident(store.Incident{
		Title:    fmt.Sprintf("%s dari %s", ev.Rule, haproxylog.CanonicalIP(ev.Subject)),
		Severity: ev.Severity, Status: "open", Owner: actor,
		Summary:   fmt.Sprintf("Dieskalasi dari kejadian keamanan #%d (%s, %d kejadian).", ev.ID, ev.Rule, ev.Count),
		CreatedAt: now, UpdatedAt: now,
	}, []int64{id})
	if err != nil {
		return 0, false
	}
	_ = h.Audit.Record(store.AuditEntry{
		UserEmail: actor, Action: "incident.create_from_event",
		Target: fmt.Sprintf("incident:%d", incID), Detail: fmt.Sprintf("escalated security event #%d", id),
	})
	return incID, true
}

// securityStatusActions are the only transitions the API accepts.
var securityStatusActions = map[string]bool{"acknowledged": true, "dismissed": true, "escalated": true}

// SecurityEventStatusAction acknowledges, dismisses or escalates one event.
// Gated by CapManageIncidents in routes.go, since triaging a detection is
// the Incident Management capability, not merely viewing security data.
type SecurityEventStatusAction struct {
	Store SecurityStore
	Audit AuditRecorder
}

func (h *SecurityEventStatusAction) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid event id", http.StatusBadRequest)
		return
	}
	status := r.FormValue("status")
	if !securityStatusActions[status] {
		http.Error(w, "invalid status", http.StatusBadRequest)
		return
	}

	u, _ := auth.UserFromContext(r.Context())
	if err := h.Store.SetSecurityEventStatus(id, status, u.Email); err != nil {
		if err == store.ErrNotFound {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "failed to update event: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := h.Audit.Record(store.AuditEntry{
		UserEmail: u.Email, RemoteIP: clientIP(r),
		Action: "security.event." + status, Target: strconv.FormatInt(id, 10),
	}); err != nil {
		http.Error(w, "status updated but could not be audit-logged: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if status == "escalated" {
		if incID, ok := h.escalateToIncident(id, u.Email); ok {
			// Take the operator to the incident the event now belongs to.
			w.Header().Set("HX-Redirect", fmt.Sprintf("/incidents/%d", incID))
			w.WriteHeader(http.StatusOK)
			return
		}
	}
	// The button that triggered this has no hx-target, so htmx's default
	// behavior would swap its own innerHTML with this response body,
	// leaving an empty button once the status buttons re-render server
	// side. HX-Refresh instead tells htmx to do a full page reload, so the
	// event detail page re-renders with the new Status/AckedBy.
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusOK)
}
