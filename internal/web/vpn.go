package web

import (
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"rsc.io/qr"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/vpn"
)

// VPNControl is the root helper behind the VPN page.
type VPNControl interface {
	Status() (vpn.Status, error)
	Add(name, publicKey, by string) (vpn.Peer, error)
	Remove(name string) error
}

// VPNPage manages the devices allowed onto the admin VPN.
type VPNPage struct {
	Control   VPNControl
	Audit     AuditRecorder
	Templates *template.Template
}

// vpnProfile is a new device's profile: shown in one answer, never stored.
type vpnProfile struct {
	Name, Config string
	QR           template.URL // empty when the text does not fit a code
}

type vpnView struct {
	Chrome
	Notice, Error string
	Status        vpn.Status
	New           *vpnProfile
}

func (p *VPNPage) view(r *http.Request) *vpnView {
	v := &vpnView{Chrome: NewChrome(r, "vpn")}
	status, err := p.Control.Status()
	if err != nil {
		v.Error = err.Error()
	}
	v.Status = status
	return v
}

// Page is GET /vpn.
func (p *VPNPage) Page(w http.ResponseWriter, r *http.Request) {
	v := p.view(r)
	v.Notice = takeFlash(w, r)
	renderTemplate(w, p.Templates, "vpn.html", v)
}

// Add is POST /api/vpn/add. The private key is made here, put in the answer
// and forgotten; the helper only ever sees the public half.
func (p *VPNPage) Add(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFromContext(r.Context())
	name := strings.TrimSpace(r.FormValue("name"))
	w.Header().Set("Cache-Control", "no-store")
	v := p.view(r)
	if v.Status.Running {
		profile, peer, err := p.newDevice(name, u.Email, v.Status)
		if err != nil {
			v.Error = err.Error()
		} else {
			v.New = profile
			_ = p.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: "vpn.add", Target: peer.Name, Detail: "alamat " + peer.IP})
			fresh := p.view(r) // the table includes the new device
			v.Status = fresh.Status
		}
	} else if v.Error == "" {
		v.Error = "VPN tidak berjalan, perangkat tidak ditambahkan"
	}
	renderTemplate(w, p.Templates, "vpn.html", v)
}

func (p *VPNPage) newDevice(name, by string, s vpn.Status) (*vpnProfile, vpn.Peer, error) {
	priv, pub, err := vpn.GenerateKey()
	if err != nil {
		return nil, vpn.Peer{}, err
	}
	peer, err := p.Control.Add(name, pub, by)
	if err != nil {
		return nil, vpn.Peer{}, err
	}
	profile := &vpnProfile{Name: peer.Name, Config: vpn.ClientConfig(vpn.ClientParams{
		PrivateKey: priv, IP: peer.IP, ServerPublicKey: s.ServerPublicKey, Endpoint: s.Endpoint, Port: s.Port, ServerIP: s.ServerIP,
	})}
	if code, err := qr.Encode(profile.Config, qr.M); err == nil {
		profile.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
	}
	return profile, peer, nil
}

// Remove is POST /api/vpn/remove.
func (p *VPNPage) Remove(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFromContext(r.Context())
	name := r.FormValue("name")
	notice := "Perangkat " + name + " dicabut."
	if err := p.Control.Remove(name); err != nil {
		notice = "Gagal: " + err.Error()
	} else {
		_ = p.Audit.Record(store.AuditEntry{UserEmail: u.Email, RemoteIP: clientIP(r), Action: "vpn.remove", Target: name})
	}
	http.SetCookie(w, &http.Cookie{
		Name: "policy_notice", Value: url.QueryEscape(notice), Path: "/",
		MaxAge: 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/vpn", http.StatusSeeOther)
}
