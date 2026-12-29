package main

import (
	"bytes"
	"html/template"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/web"
)

func renderGeo(t *testing.T, role store.Role) string {
	t.Helper()
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	g := &web.GeoBlock{Service: &web.PoolService{Config: fileConfig{content: "frontend http_in\n    bind :80\n"}}, Templates: tpl}
	r := httptest.NewRequest("GET", "/security/geo", nil)
	var out bytes.Buffer
	if err := tpl.ExecuteTemplate(&out, "geo_content", g.View(r, web.Chrome{User: store.User{Role: role}}, "")); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestGeoPageWithoutDatabase(t *testing.T) {
	got := renderGeo(t, store.RoleSuperAdmin)
	for _, want := range []string{"KONSOLGW_GEOIP=dbip", "<fieldset disabled", `action="/api/geo"`, "Indonesia"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(renderGeo(t, store.RoleViewer), `action="/api/geo"`) {
		t.Error("viewer gets the form")
	}
}

func TestGeoRoutePermissions(t *testing.T) {
	raw, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`mux.Handle("GET /security/geo", chain(http.HandlerFunc(geoBlock.Page), requireAuth, requireViewSecurity))`,
		`mux.Handle("POST /api/geo", chain(http.HandlerFunc(geoBlock.Save), requireAuth, requireManageConfig, auth.RequireCSRF))`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("routes.go misses %s", want)
		}
	}
}

func TestGeoPageWarnsWhenConfigDiffers(t *testing.T) {
	raw, err := templatesFS.ReadFile("templates/geo.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "ne .Mode .Setting.Mode") {
		t.Error("no warning when the config and the saved choice differ")
	}
}

type geoSaved string

func (s geoSaved) GetSetting(string) (string, error) { return string(s), nil }
func (geoSaved) SetSetting(string, string) error     { return nil }

// The page says whether the block is in force, and for which countries.
func TestGeoPageSaysWhatIsApplied(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(config, saved string) string {
		g := &web.GeoBlock{Service: &web.PoolService{Config: fileConfig{content: config}}, Settings: geoSaved(saved), Templates: tpl}
		var out bytes.Buffer
		v := g.View(httptest.NewRequest("GET", "/security/geo", nil), web.Chrome{User: store.User{Role: store.RoleViewer}}, "")
		if err := tpl.ExecuteTemplate(&out, "geo_content", v); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	const off = "frontend http_in\n    bind :80\n"
	logging, err := haproxycfg.SetGeoBlock(off, []string{"http_in"}, "log")
	if err != nil {
		t.Fatal(err)
	}
	deny, err := haproxycfg.SetGeoBlock(off, []string{"http_in"}, "deny")
	if err != nil {
		t.Fatal(err)
	}
	const saved = `{"mode":"log","countries":["RU","CN"],"asns":[64500],"ranges":12,"built_at":"2026-12-29T10:20:00Z"}`

	got := render(logging, saved)
	for _, want := range []string{"Diterapkan: hanya mencatat", "Belum ada yang ditolak", "Negara (2)", "China (CN)", "Russia (RU)", "Jaringan (1)", "AS64500", "29 Dec 2026 10:20", `href="/security?layer=geolog"`} {
		if !strings.Contains(got, want) {
			t.Errorf("log mode: missing %q", want)
		}
	}
	got = render(deny, strings.Replace(saved, `"log"`, `"deny"`, 1))
	for _, want := range []string{"Diterapkan: menolak", "403", "China (CN)", `href="/security?layer=geo"`} {
		if !strings.Contains(got, want) {
			t.Errorf("deny mode: missing %q", want)
		}
	}
	got = render(off, saved)
	for _, want := range []string{"Belum diterapkan", "Tidak ada negara yang diblokir", "Pilihan tersimpan", "Russia (RU)"} {
		if !strings.Contains(got, want) {
			t.Errorf("off: missing %q", want)
		}
	}
	if got = render(off, ""); strings.Contains(got, "Pilihan tersimpan") {
		t.Error("nothing was saved")
	}
}
