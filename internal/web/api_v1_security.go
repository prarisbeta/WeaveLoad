package web

import (
	"net"
	"net/http"
	"strconv"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/store"
)

// apiSecurityMaxLimit bounds one page of GET /api/v1/security/events.
const apiSecurityMaxLimit = 200

// APIV1SecurityEventsHandler handles GET /api/v1/security/events: the data of
// the /security page (detections with the same filters, newest first, plus
// the top risk IPs) for API and MCP callers. ip_info adds each IP's country
// and ASN (Geo) and the ISP AbuseIPDB reported (Intel), when known.
type APIV1SecurityEventsHandler struct {
	Store SecurityStore
	Intel IntelPeeker // optional
	Geo   GeoLocator  // optional
}

func (h *APIV1SecurityEventsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rule, severity, status := q.Get("rule"), q.Get("severity"), q.Get("status")
	if !validSecurityRules[rule] || !validSecuritySeverities[severity] || !validSecurityStatuses[status] {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "invalid rule, severity or status filter"})
		return
	}
	subject := haproxylog.CanonicalIP(q.Get("ip"))
	if subject != "" && net.ParseIP(subject) == nil {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "invalid ip filter"})
		return
	}
	since := q.Get("since")
	if since != "" && since != "1h" && since != "24h" && since != "7d" {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "since must be 1h, 24h or 7d"})
		return
	}
	limit := clampQueryInt(q.Get("limit"), securityEventsPageSize, 1, apiSecurityMaxLimit)
	page := clampQueryInt(q.Get("page"), 1, 1, 1<<20)

	events, total, err := h.Store.ListSecurityEvents(store.SecurityFilter{
		Rule: rule, Severity: severity, Status: status, Subject: subject,
		Since: sinceFromQuery(since), Limit: limit, Offset: (page - 1) * limit,
	})
	if err != nil {
		writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read security events: " + err.Error()})
		return
	}
	topRisk, err := h.Store.ListTopRisk(10)
	if err != nil {
		writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read risk profiles: " + err.Error()})
		return
	}
	if since == "" {
		since = "24h"
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{
		Success: true,
		Data:    map[string]any{"events": events, "top_risk": topRisk, "ip_info": ipGeoFor(h.Geo, h.Intel, events, topRisk)},
		Meta:    map[string]any{"total": total, "page": page, "limit": limit, "since": since},
	})
}

// APIV1SecurityEventHandler handles GET /api/v1/security/events/{id}: one
// detection with its evidence, and the risk profile of its subject when the
// subject is an IP, plus its country, ASN and ISP when known.
type APIV1SecurityEventHandler struct {
	Store SecurityStore
	Intel IntelPeeker // optional
	Geo   GeoLocator  // optional
}

func (h *APIV1SecurityEventHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIJSON(w, http.StatusBadRequest, APIResponse{Error: "invalid event id"})
		return
	}
	ev, err := h.Store.GetSecurityEvent(id)
	if err == store.ErrNotFound {
		writeAPIJSON(w, http.StatusNotFound, APIResponse{Error: "security event not found"})
		return
	}
	if err != nil {
		writeAPIJSON(w, http.StatusInternalServerError, APIResponse{Error: "failed to read security event: " + err.Error()})
		return
	}
	out := map[string]any{"event": ev}
	if ev.SubjectType == "ip" {
		if risk, err := h.Store.GetIPRisk(ev.Subject); err == nil {
			out["risk"] = risk
		}
		if geo := lookupGeo(h.Geo, h.Intel, ev.Subject); !geo.empty() {
			out["ip_info"] = geo
		}
	}
	writeAPIJSON(w, http.StatusOK, APIResponse{Success: true, Data: out})
}

// clampQueryInt parses v, falling back to def when empty or not a number,
// and keeps the result within [lo, hi].
func clampQueryInt(v string, def, lo, hi int) int {
	n, err := strconv.Atoi(v)
	if err != nil {
		n = def
	}
	return min(max(n, lo), hi)
}
