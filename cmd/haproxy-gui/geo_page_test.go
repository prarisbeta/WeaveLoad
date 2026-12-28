package main

import (
	"bytes"
	"html/template"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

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
