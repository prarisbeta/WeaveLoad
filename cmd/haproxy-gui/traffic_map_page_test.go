package main

import (
	"html/template"
	"strings"
	"testing"

	"haproxy-gui/internal/web"
)

func TestTrafficMapTemplate(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(data any) string {
		var b strings.Builder
		if err := tpl.ExecuteTemplate(&b, "traffic_map", data); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	view := map[string]any{
		"Filter": "denied", "TwoHours": true, "Unlocated": 7,
		"Links":  []map[string]any{{"Name": "Semua", "URL": "/traffic?site=a.id", "On": false}, {"Name": "Ditolak", "URL": "/traffic?map=denied&site=a.id", "On": true}},
		"Shapes": []map[string]any{{"Code": "ID", "Name": "<b>x</b>", "Path": "M1 1Z", "N": 3, "Level": 5}},
		"Rows":   []map[string]any{{"Code": "ID", "Name": "Indonesia", "N": 3, "Pct": 100.0}},
	}
	got := render(view)
	for _, want := range []string{
		`d="M1 1Z"`, `class="heat-5"`, `data-code="ID"`, "&lt;b&gt;x&lt;/b&gt;: 3", "DB-IP",
		"/traffic?map=denied&amp;site=a.id", "jam berjalan dan sebelumnya", "Tanpa lokasi: 7", "Indonesia",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(got, "style=") || strings.Contains(got, "<b>x</b>") {
		t.Error("inline style or unescaped name")
	}
	if off := render(map[string]any{"GeoOff": true}); !strings.Contains(off, "KONSOLGW_GEOIP=dbip") || strings.Contains(off, "<svg") {
		t.Error("GeoIP off must show the hint and no map")
	}
	if e := render(map[string]any{"Empty": true}); !strings.Contains(e, "Belum ada permintaan berlokasi pada rentang ini") {
		t.Error("empty state missing")
	}
}

func TestTrafficMapLiveTemplate(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tpl.ExecuteTemplate(&b, "traffic_map", map[string]any{"GeoOff": true, "LiveURL": "/api/summary/live?site=a.id"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`hx-get="/api/summary/live?site=a.id"`, "every 5s", "data-live-pause", "Belum ada permintaan yang ditolak"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	b.Reset()
	if err := tpl.ExecuteTemplate(&b, "traffic_map", map[string]any{"GeoOff": true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "hx-get") {
		t.Error("no live list without a URL")
	}
}

func TestTrafficMapGlobeTemplate(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	view := map[string]any{"Shapes": []map[string]any{{"Code": "ID", "Name": "Indonesia", "Path": "M1 1Z", "N": 1, "Level": 5}}}
	if err := tpl.ExecuteTemplate(&b, "traffic_map", view); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`data-world="/static/world.json"`, `data-map-view="flat"`, `data-map-view="globe"`,
		`<canvas id="origin-globe" tabindex="0"`, "aria-label=", `<script src="/static/map.js" defer></script>`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}
