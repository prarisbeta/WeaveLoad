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
		`mux.Handle("POST /api/geo/delete", chain(http.HandlerFunc(geoBlock.Delete), requireAuth, requireManageConfig, auth.RequireCSRF))`,
		`mux.Handle("POST /api/geo/sync", chain(http.HandlerFunc(geoBlock.Sync), requireAuth, requireManageConfig, auth.RequireCSRF))`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("routes.go misses %s", want)
		}
	}
}

type geoSaved string

func (s geoSaved) GetSetting(key string) (string, error) {
	if key == "geo_rules" && s != "" {
		return string(s), nil
	}
	return "", store.ErrNotFound
}
func (geoSaved) SetSetting(string, string) error { return nil }

const geoPageCfg = `defaults
    mode http

frontend https_gui_in
    bind :9443
    default_backend gui

frontend http_in
    bind :80
    default_backend web

backend web
    server a 10.0.0.2:80 check

backend api
    server b 10.0.0.3:80 check

backend raw
    mode tcp
    server c 10.0.0.4:25

backend gui
    server g 127.0.0.1:9900
`

const geoPageRules = `{"next_id":4,"built_at":"2026-12-29T10:20:00Z","rules":[
{"id":1,"action":"deny","match":"list","countries":["CN"],"asns":[64500],"pools":["web"],"ranges":12},
{"id":2,"action":"log","match":"list","countries":["RU"],"ranges":3},
{"id":3,"action":"log","match":"rest","pools":["gone"]}]}`

func renderGeoRules(t *testing.T, role store.Role, target, config, saved string) string {
	t.Helper()
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	g := &web.GeoBlock{Service: &web.PoolService{Config: fileConfig{content: config}}, Settings: geoSaved(saved), Templates: tpl}
	var out bytes.Buffer
	v := g.View(httptest.NewRequest("GET", target, nil), web.Chrome{User: store.User{Role: role}}, "")
	if err := tpl.ExecuteTemplate(&out, "geo_content", v); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The page says what each rule does, where, and whether it is in force.
func TestGeoPageListsRules(t *testing.T) {
	config, err := haproxycfg.SetGeoRules(geoPageCfg, []string{"http_in"},
		[]haproxycfg.GeoRule{{ID: 1, Action: "deny", Match: "list", Pools: []string{"web"}, File: "/m/geo_1.lst"}})
	if err != nil {
		t.Fatal(err)
	}
	got := renderGeoRules(t, store.RoleSuperAdmin, "/security/geo?edit=2", config, geoPageRules)
	for _, want := range []string{
		"Tolak (403)", "Hanya catat", "Semua pool", "China (CN)", "AS64500", "Diterapkan di web", "Belum diterapkan",
		"Pool tidak ada atau tidak bisa diberi aturan: gone", "Tidak aktif", "29 Dec 2026 10:20", "Ubah aturan #2", `name="id" value="2"`,
		`value="RU" checked`, `name="pool" value="web"`, `name="pool" value="api"`, `action="/api/geo/delete"`,
		"hampir setiap permintaan akan tercatat, database tumbuh jauh lebih cepat.", `data-filter-list="geo-countries"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{`name="pool" value="gui"`, `name="pool" value="raw"`, "style="} {
		if strings.Contains(got, bad) {
			t.Errorf("has %q", bad)
		}
	}

	if !strings.Contains(got, "tidak sama dengan aturan tersimpan") || !strings.Contains(got, `action="/api/geo/sync"`) {
		t.Error("drift not reported")
	}
	renamed := strings.Replace(config, "\nbackend web\n", "\nbackend web2\n", 1)
	if out := renderGeoRules(t, store.RoleSuperAdmin, "/security/geo", renamed, geoPageRules); !strings.Contains(out, "Masih berlaku di web2") {
		t.Error("renamed pool not reported")
	}
	for _, want := range []string{
		`class="danger"`, `data-confirm="Hapus aturan #1? HAProxy dimuat ulang."`, `href="#geo-form"`,
		`class="geo-list-fields"`, `class="geo-checks geo-pools"`, `class="hint geo-rest-note"`,
		`data-chosen-for="geo-countries">Dipilih: Russia (RU)`, "Tidak ada negara yang cocok",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("design: missing %q", want)
		}
	}
	viewer := renderGeoRules(t, store.RoleViewer, "/security/geo", config, geoPageRules)
	if !strings.Contains(viewer, "China (CN)") || strings.Contains(viewer, `action="/api/geo`) {
		t.Error("viewer must see the rules and no forms")
	}
	noDB := renderGeoRules(t, store.RoleSuperAdmin, "/security/geo", config, geoPageRules)
	if !strings.Contains(noDB, "<fieldset disabled") || !strings.Contains(noDB, `action="/api/geo/delete"`) {
		t.Error("without a database: form off, delete still there")
	}
	bad := renderGeoRules(t, store.RoleSuperAdmin, "/security/geo", config, "{")
	if strings.Contains(bad, "Belum ada aturan") {
		t.Error("unreadable rules shown as none")
	}
	if !strings.Contains(bad, "aturan tersimpan tidak bisa dibaca") {
		t.Error("unreadable rules not reported")
	}
}
