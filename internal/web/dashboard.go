// Package web wires HTTP handlers for the dashboard, runtime controls, the
// config editor, certificate management, and the audit log. Handlers are
// kept thin: parse the request, call into runtime/stats/cfgfile/store, log
// to the audit trail, render.
package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/runtime"
	"haproxy-gui/internal/stats"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/sysinfo"
)

// StatsSource is the subset of *runtime.Client the dashboard needs.
type StatsSource interface {
	ShowStat() (string, error)
}

// AuditRecorder is the subset of *store.Store the handlers need for logging.
type AuditRecorder interface {
	Record(store.AuditEntry) error
}

// SysSampler is the subset of *sysinfo.Sampler the dashboard needs.
type SysSampler interface {
	Read(diskPaths []string) sysinfo.Snapshot
}

// dashboardData is what both dashboard.html and dashboard_table.html render
// — shared by the initial page load, the htmx poll, and the post-action
// refresh, so all three always agree on what fields the templates can use.
type dashboardData struct {
	Chrome
	Snapshot   stats.Snapshot
	CanOperate bool
	CanAdmin   bool
	Sys        sysinfo.Snapshot
	Attn       *attention // pending actions, alerts, incidents; nil when not shown
	Chart      requestChart
	Summary    *summaryView // nil without a rollup
}

// DashboardHandler renders the live frontend/backend/server table plus host
// resource usage (CPU/RAM/disk/network).
type DashboardHandler struct {
	Stats     StatsSource
	Sys       SysSampler
	DiskPaths []string
	Templates *template.Template
	// Attention, when set, adds the "Perlu perhatian" panel for users who may
	// view security data.
	Attention SecopsStore
	// LogPath is the access log behind the one-hour request chart.
	LogPath string
	chart   chartCache
	// Summary, when set, puts the path of a request above the server status.
	Summary *SummaryBuilder
}

// statusError pairs a user-facing message with the HTTP status it should
// produce, so buildData's two failure modes (upstream unreachable vs. our
// own parser choking on what it returned) keep their distinct status codes
// through the shared helper both DashboardHandler and ServerActionHandler
// use.
type statusError struct {
	status int
	msg    string
}

func (e *statusError) Error() string { return e.msg }

func (h *DashboardHandler) buildData(r *http.Request) (dashboardData, *statusError) {
	raw, err := h.Stats.ShowStat()
	if err != nil {
		return dashboardData{}, &statusError{http.StatusBadGateway, "Tidak bisa terhubung ke sistem gateway: " + err.Error()}
	}
	snap, err := stats.Parse(raw)
	if err != nil {
		return dashboardData{}, &statusError{http.StatusInternalServerError, "Data trafik tidak bisa dibaca: " + err.Error()}
	}

	u, _ := auth.UserFromContext(r.Context())
	var sys sysinfo.Snapshot
	if h.Sys != nil {
		sys = h.Sys.Read(h.DiskPaths)
	}
	var attn *attention
	if h.Attention != nil && u.Role.Can(store.CapViewSecurity) {
		if a, err := collectAttention(h.Attention); err == nil {
			attn = &a
		}
	}
	return dashboardData{
		Chrome:     NewChrome(r, "dashboard"),
		Snapshot:   snap,
		CanOperate: u.Role.Can(store.CapRuntimeControl),
		CanAdmin:   u.Role.Can(store.CapManageConfig),
		Sys:        sys,
		Attn:       attn,
		Chart:      h.chart.get(h.LogPath, time.Now()),
	}, nil
}

func (h *DashboardHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, statusErr := h.buildData(r)
	if statusErr != nil {
		http.Error(w, statusErr.msg, statusErr.status)
		return
	}

	if isHTMXRequest(r) {
		renderTemplate(w, h.Templates, "dashboard_table.html", data)
		return
	}
	if h.Summary != nil {
		sites := data.Sites
		scope := ParseScope(r, sites, "7d")
		data.Chrome = data.Chrome.WithScope(scope).Keeping(r, "layer", "top")
		data.Ranges7 = true
		data.Summary = h.Summary.Build(r, data.Chrome)
		data.Summary.Notice = takeFlash(w, r)
	}
	renderTemplate(w, h.Templates, "dashboard.html", data)
}

func isHTMXRequest(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true"
}

// renderTemplate renders into a buffer first, not straight to w: writing
// directly means a mid-render template error arrives after some output (and
// a 200 status) is already flushed, so the later http.Error both logs a
// "superfluous WriteHeader" warning and serves the client broken, truncated
// HTML instead of the error.
func renderTemplate(w http.ResponseWriter, t *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	buf.WriteTo(w)
}

// ServerControl is the subset of *runtime.Client the runtime-control
// handler needs.
type ServerControl interface {
	SetServerState(backend, server string, state runtime.ServerState) error
	SetServerWeight(backend, server, weight string) error
}

// ServerActionHandler enables/disables/drains a server, or changes its
// weight, and records the action in the audit log. Wiring this behind
// auth.RequireCapability(store.CapRuntimeControl) is the caller's responsibility.
type ServerActionHandler struct {
	Runtime   ServerControl
	Audit     AuditRecorder
	Templates *template.Template
	// Refresh re-fetches stats for the fragment re-render after a
	// successful action, so the dashboard row updates without a full
	// page reload. Same signature as DashboardHandler's dependency.
	Refresh   StatsSource
	Sys       SysSampler
	DiskPaths []string
}

type serverActionRequest struct {
	Backend string `json:"backend"`
	Server  string `json:"server"`
	Action  string `json:"action"` // "ready" | "drain" | "maint" | "weight"
	Weight  string `json:"weight"` // only for action=weight
}

func (h *ServerActionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req serverActionRequest
	if err := parseRequest(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if !runtime.ValidName(req.Backend) || !runtime.ValidName(req.Server) {
		http.Error(w, "invalid backend or server name", http.StatusBadRequest)
		return
	}

	u, _ := auth.UserFromContext(r.Context())
	target := req.Backend + "/" + req.Server

	var actionErr error
	var auditAction, auditDetail string

	switch req.Action {
	case "ready", "drain", "maint":
		actionErr = h.Runtime.SetServerState(req.Backend, req.Server, runtime.ServerState(req.Action))
		auditAction = "server." + req.Action
	case "weight":
		actionErr = h.Runtime.SetServerWeight(req.Backend, req.Server, req.Weight)
		auditAction = "server.weight"
		auditDetail = "weight=" + req.Weight
	default:
		http.Error(w, "unknown action: "+req.Action, http.StatusBadRequest)
		return
	}

	status := "ok"
	if actionErr != nil {
		status = "error: " + actionErr.Error()
	}
	if err := h.Audit.Record(store.AuditEntry{
		UserEmail: u.Email,
		RemoteIP:  clientIP(r),
		Action:    auditAction,
		Target:    target,
		Detail:    strings.TrimSpace(auditDetail + " result=" + status),
	}); err != nil {
		// Audit failure must not be silently swallowed: the operator needs
		// to know the action's effect on HAProxy may be unrecorded.
		http.Error(w, "action may have applied but failed to audit-log: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if actionErr != nil {
		http.Error(w, actionErr.Error(), http.StatusBadGateway)
		return
	}
	// Lets the pool page (which posts here with hx-swap="none") refresh its
	// own members table; harmless on the dashboard, which swaps the body.
	w.Header().Set("HX-Trigger", memberChangedEvent)

	if h.Refresh == nil || h.Templates == nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	raw, err := h.Refresh.ShowStat()
	if err != nil {
		http.Error(w, "Aksi berhasil, tapi gagal memuat ulang data trafik: "+err.Error(), http.StatusBadGateway)
		return
	}
	snap, err := stats.Parse(raw)
	if err != nil {
		http.Error(w, "Aksi berhasil, tapi data trafik terbaru tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var sys sysinfo.Snapshot
	if h.Sys != nil {
		sys = h.Sys.Read(h.DiskPaths)
	}
	renderTemplate(w, h.Templates, "dashboard_table.html", dashboardData{
		Chrome:     NewChrome(r, "dashboard"),
		Snapshot:   snap,
		CanOperate: u.Role.Can(store.CapRuntimeControl),
		CanAdmin:   u.Role.Can(store.CapManageConfig),
		Sys:        sys,
	})
}

func parseRequest(r *http.Request, out *serverActionRequest) error {
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(out); err != nil {
			return fmt.Errorf("invalid JSON body: %w", err)
		}
		return nil
	}
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("invalid form body: %w", err)
	}
	out.Backend = r.FormValue("backend")
	out.Server = r.FormValue("server")
	out.Action = r.FormValue("action")
	out.Weight = r.FormValue("weight")
	return nil
}

// clientIP extracts the request's remote address without the port, for the
// audit log. It intentionally does not trust X-Forwarded-For, since this
// app is meant to sit directly behind HAProxy on localhost or a private
// network, not behind an arbitrary untrusted proxy chain.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
