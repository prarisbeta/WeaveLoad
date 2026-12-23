package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/web"
)

type proofList struct{}

func (proofList) Lines() ([]string, error) { return []string{"1.1.1.1", "2.2.2.2"}, nil }
func (proofList) ListBlockProofs() (map[string]store.BlockProof, error) {
	at := time.Now().Add(-5 * time.Minute)
	return map[string]store.BlockProof{
		"1.1.1.1": {Status: "proven", CheckedAt: at},
		"2.2.2.2": {Status: "leak", Detail: "host <script>x</script>", CheckedAt: at},
	}, nil
}

const twoFronts = "frontend http_in\n    bind :80\n    default_backend b\n\nfrontend https_in\n    bind :443\n    default_backend b\n"

func TestBlockedPage_Proof(t *testing.T) {
	fronts := []string{"http_in", "https_in"}
	listed, _, _ := haproxycfg.EnsureBlocklistDeny(twoFronts, fronts)
	full, _, _ := haproxycfg.EnsureProbe(listed, fronts)

	get := func(cfg string, role store.Role, fw bool, notice string) string {
		h := &web.BlockedPage{
			Deps: blocked.Deps{Blocklist: proofList{}, Proofs: proofList{}}, Templates: realTemplates(t),
			Config: fileConfig{cfg}, FirewallSync: func() bool { return fw },
		}
		req := httptest.NewRequest(http.MethodGet, "/security/blocked", nil)
		if notice != "" {
			req.AddCookie(&http.Cookie{Name: "policy_notice", Value: url.QueryEscape(notice)})
		}
		req = req.WithContext(auth.WithUser(req.Context(), store.User{Email: "a@b.c", Role: role}, store.Session{CSRFToken: "tok"}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("code %d: %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	check := func(name, body string, has, hasNot []string) {
		t.Helper()
		if i := strings.Index(body, "<h1>IP Diblok"); i >= 0 {
			body = body[i:]
		}
		for _, w := range has {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", name, w)
			}
		}
		for _, w := range hasNot {
			if strings.Contains(body, w) {
				t.Errorf("%s: must not contain %q", name, w)
			}
		}
	}

	const install, run, remove = `action="/api/blocklist/probe/install"`, `action="/api/blocklist/probe"`, `value="remove"`
	check("installed, admin", get(full, store.RolePlatformAdmin, false, ""),
		[]string{"1 terbukti, 1 bocor", "Terbukti ditolak", "Bocor", "&lt;script&gt;", "5 menit lalu", run, remove, `value="2.2.2.2"`},
		[]string{"<script>x", "Pasang uji blokir", "firewall"})
	check("not installed", get(listed, store.RolePlatformAdmin, true, "Gagal: x"),
		[]string{"Pasang uji blokir", install, "firewall", "notice-bad", "Gagal: x"}, []string{run, remove, "disabled"})
	check("no blocklist rule", get(twoFronts, store.RolePlatformAdmin, false, "Uji berjalan."),
		[]string{"Pasang uji blokir", "disabled", "aturan blokir belum", "notice-ok"}, []string{run})
	check("viewer", get(full, store.RoleViewer, false, ""), []string{"Terbukti ditolak"}, []string{run, install})
	check("viewer, not installed", get(listed, store.RoleViewer, false, ""), nil, []string{install, run})
}
