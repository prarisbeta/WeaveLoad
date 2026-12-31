package web

import (
	"net/http"
	"strconv"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

// AlertLister is the subset of store needed to list and acknowledge alerts.
type AlertLister interface {
	ListActiveAlerts(limit int) ([]store.Alert, error)
	CountActiveAlerts() (int, error)
	AckAlert(id int64, userEmail string) error
}

// AlertAckHandler acknowledges an alert (POST /api/alerts/{id}/ack).
type AlertAckHandler struct {
	Store AlertLister
	Audit AuditRecorder
}

func (h *AlertAckHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/secops", http.StatusSeeOther)
		return
	}
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid alert id", http.StatusBadRequest)
		return
	}

	u, _ := auth.UserFromContext(r.Context())
	if err := h.Store.AckAlert(id, u.Email); err != nil {
		http.Error(w, "failed to ack alert: "+err.Error(), http.StatusBadRequest)
		return
	}

	if h.Audit != nil {
		_ = h.Audit.Record(store.AuditEntry{
			UserEmail: u.Email, RemoteIP: clientIP(r),
			Action: "alert.ack", Target: strconv.FormatInt(id, 10),
			Detail: "status=acked",
		})
	}

	http.Redirect(w, r, "/secops", http.StatusSeeOther)
}
