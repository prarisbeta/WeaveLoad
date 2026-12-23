package web

import (
	"context"
	"html/template"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/fleet"
	"haproxy-gui/internal/store"
)

// FleetSetup serves the Fleet setup wizard: choose hub or node, pair them
// with one copy-paste code, and switch back to standalone.
type FleetSetup struct {
	Manager   *fleet.Manager
	Collect   func(ctx context.Context, name string) fleet.Report
	CertPath  string // this gateway's GUI certificate (haproxy-gui.pem), for the pin
	Audit     AuditRecorder
	Templates *template.Template
}

type fleetSetupView struct {
	Chrome
	Role       string
	HubURL     string
	NodeName   string
	Pinned     bool
	DefaultURL string
	DefaultPin string
	PinFound   bool
	Code       string // shown once, right after adding a node
	CodeNode   string
	Nodes      []string // paired nodes (hub)
	Notice     string
	Error      string
}

func (h *FleetSetup) view(r *http.Request) fleetSetupView {
	cfg := h.Manager.Get()
	v := fleetSetupView{
		Chrome: NewChrome(r, "fleet"), Role: cfg.Role, HubURL: cfg.HubURL, NodeName: cfg.NodeName,
		Pinned: cfg.Pin != "", DefaultURL: "https://" + r.Host,
	}
	for _, n := range cfg.Nodes {
		v.Nodes = append(v.Nodes, n.Name)
	}
	if h.CertPath != "" {
		if pin, err := fleet.CertFingerprint(h.CertPath); err == nil {
			v.DefaultPin, v.PinFound = pin, true
		}
	}
	return v
}

func (h *FleetSetup) render(w http.ResponseWriter, v fleetSetupView) {
	// The page may carry the one-time pairing code: keep it out of caches.
	w.Header().Set("Cache-Control", "no-store")
	renderTemplate(w, h.Templates, "fleet_setup.html", v)
}

func (h *FleetSetup) audit(r *http.Request, action, target string) {
	if h.Audit == nil {
		return
	}
	u, _ := auth.UserFromContext(r.Context())
	_ = h.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: action, Target: target})
}

// Page handles GET /fleet/setup.
func (h *FleetSetup) Page(w http.ResponseWriter, r *http.Request) {
	h.render(w, h.view(r))
}

// EnableHub handles POST /fleet/setup/hub.
func (h *FleetSetup) EnableHub(w http.ResponseWriter, r *http.Request) {
	url := r.FormValue("hub_url")
	pin := strings.TrimSpace(r.FormValue("pin"))
	v := h.view(r)
	if err := h.Manager.EnableHub(url, pin); err != nil {
		v.Error = err.Error()
		h.render(w, v)
		return
	}
	h.audit(r, "fleet.hub_enable", url)
	v = h.view(r)
	v.Notice = "Hub aktif. Tambahkan node di bawah untuk mendapat kode pairing."
	h.render(w, v)
}

// AddNode handles POST /fleet/setup/hub/node: one token per node.
func (h *FleetSetup) AddNode(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("node_name"))
	code, err := h.Manager.AddNode(name)
	v := h.view(r)
	if err != nil {
		v.Error = err.Error()
		h.render(w, v)
		return
	}
	h.audit(r, "fleet.node_add", name)
	v = h.view(r)
	v.Code, v.CodeNode = code, name
	v.Notice = "Salin kode pairing untuk node " + name + ": kode ini hanya tampil sekali."
	h.render(w, v)
}

// RemoveNode handles POST /fleet/setup/hub/node/remove: revoke one token.
func (h *FleetSetup) RemoveNode(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("node_name"))
	v := h.view(r)
	if err := h.Manager.RemoveNode(name); err != nil {
		v.Error = err.Error()
		h.render(w, v)
		return
	}
	h.audit(r, "fleet.node_remove", name)
	v = h.view(r)
	v.Notice = "Token node " + name + " dicabut."
	h.render(w, v)
}

// ConnectNode handles POST /fleet/setup/node.
func (h *FleetSetup) ConnectNode(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	err := h.Manager.ConnectNode(ctx, r.FormValue("code"), h.Collect)
	v := h.view(r)
	if err != nil {
		v.Error = err.Error()
		h.render(w, v)
		return
	}
	h.audit(r, "fleet.node_connect", h.Manager.Get().NodeName)
	v = h.view(r)
	v.Notice = "Terhubung. Node ini melapor ke hub tiap menit."
	h.render(w, v)
}

// Disable handles POST /fleet/setup/off.
func (h *FleetSetup) Disable(w http.ResponseWriter, r *http.Request) {
	v := h.view(r)
	if err := h.Manager.Disable(); err != nil {
		v.Error = err.Error()
		h.render(w, v)
		return
	}
	h.audit(r, "fleet.disable", "")
	v = h.view(r)
	v.Notice = "Fleet dimatikan di gateway ini."
	h.render(w, v)
}

// CertPathIn returns the GUI certificate path inside sslDir.
func CertPathIn(sslDir string) string { return filepath.Join(sslDir, "haproxy-gui.pem") }
