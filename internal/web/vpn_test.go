package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"haproxy-gui/internal/vpn"
)

type fakeVPN struct {
	status         vpn.Status
	statusErr, err error
	added, removed []string
}

func (f *fakeVPN) Status() (vpn.Status, error) { return f.status, f.statusErr }
func (f *fakeVPN) Add(name, pub, by string) (vpn.Peer, error) {
	f.added = []string{name, pub, by}
	return vpn.Peer{Name: name, PublicKey: pub, IP: "10.77.1.2"}, f.err
}
func (f *fakeVPN) Remove(name string) error {
	f.removed = append(f.removed, name)
	return f.err
}

func liveVPN() *fakeVPN {
	return &fakeVPN{status: vpn.Status{Running: true, ServerPublicKey: "SERVERPUB", Endpoint: "103.31.159.8", Port: 51820, ServerIP: "10.77.1.1"}}
}

func vpnPage(t *testing.T, f *fakeVPN, audit *fakeAudit) *VPNPage {
	t.Helper()
	tpl := mustParse(t, `{{define "vpn.html"}}run={{.Status.Running}} err={{.Error}} {{with .New}}[{{.Name}}]{{.Config}} <img src="{{.QR}}">{{end}}{{end}}`)
	return &VPNPage{Control: f, Audit: audit, Templates: tpl}
}

func vpnPost(h http.HandlerFunc, path string, form url.Values) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, adminReq(http.MethodPost, path, form))
	return rec
}

func TestVPNAdd_ShowsProfileOnce(t *testing.T) {
	f, audit := liveVPN(), &fakeAudit{}
	rec := vpnPost(vpnPage(t, f, audit).Add, "/api/vpn/add", url.Values{"name": {"laptop"}})
	body := rec.Body.String()
	for _, want := range []string{"[laptop]", "PrivateKey = ", "PublicKey = SERVERPUB", "Endpoint = 103.31.159.8:51820", "data:image/png;base64,"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("profile may be cached")
	}
	_, after, _ := strings.Cut(body, "PrivateKey = ")
	priv, _, _ := strings.Cut(after, "\n")
	priv = strings.ReplaceAll(priv, "&#43;", "+")
	if pub, err := vpn.PublicKey(priv); err != nil || pub != f.added[1] {
		t.Errorf("profile key does not match the registered one: %v", err)
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "vpn.add" || audit.entries[0].Target != "laptop" ||
		strings.Contains(audit.entries[0].Detail, priv) || f.added[1] == priv {
		t.Errorf("audit = %+v", audit.entries)
	}
}

func TestVPNAdd_HelperError(t *testing.T) {
	f, audit := liveVPN(), &fakeAudit{}
	f.err = errors.New("perangkat \"laptop\" sudah ada")
	body := vpnPost(vpnPage(t, f, audit).Add, "/api/vpn/add", url.Values{"name": {"laptop"}}).Body.String()
	if !strings.Contains(body, "sudah ada") || strings.Contains(body, "PrivateKey") || len(audit.entries) != 0 {
		t.Errorf("body=%s audit=%+v", body, audit.entries)
	}
}

func TestVPNAdd_NotRunning(t *testing.T) {
	f := &fakeVPN{statusErr: errors.New("sudo: a password is required")}
	body := vpnPost(vpnPage(t, f, &fakeAudit{}).Add, "/api/vpn/add", url.Values{"name": {"laptop"}}).Body.String()
	if f.added != nil || !strings.Contains(body, "run=false") {
		t.Errorf("added=%v body=%s", f.added, body)
	}
}

func TestVPNRemove_Audits(t *testing.T) {
	f, audit := liveVPN(), &fakeAudit{}
	rec := vpnPost(vpnPage(t, f, audit).Remove, "/api/vpn/remove", url.Values{"name": {"laptop"}})
	if rec.Code != http.StatusSeeOther || len(f.removed) != 1 || len(audit.entries) != 1 || audit.entries[0].Action != "vpn.remove" {
		t.Errorf("code=%d removed=%v audit=%+v", rec.Code, f.removed, audit.entries)
	}
}
