package main

import (
	"html/template"
	"strings"
	"testing"

	"haproxy-gui/internal/store"
	"haproxy-gui/internal/traffic"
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

func TestTrafficPagePanelFirst(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(canLive, longRange bool) string {
		var b strings.Builder
		data := map[string]any{
			"Language": "id", "LongRange": longRange, "User": store.User{}, "Summary": traffic.Summary{},
			"Requests": map[string]any{}, "Errors": map[string]any{},
			"Origin": map[string]any{
				"CanLive": canLive, "Site": "a.id", "Total": 120, "Top": "Asia",
				"Shapes": []map[string]any{{"Code": "ID", "Name": "Indonesia", "Path": "M1 1Z", "N": 1, "Level": 5}},
				"Tiles":  []map[string]any{{"Value": "Asia", "N": 90, "Pct": 93.8}},
			},
		}
		if err := tpl.ExecuteTemplate(&b, "traffic_content", data); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	got := render(true, false)
	panel, numbers := strings.Index(got, `id="origin-title"`), strings.Index(got, "Total permintaan")
	if panel < 0 || numbers < panel {
		t.Errorf("panel %d must come before the numbers %d", panel, numbers)
	}
	for _, want := range []string{
		`data-globe="spin"`, `data-globe="out"`, `data-globe="in"`, `data-globe="reset"`,
		`id="live-total">120<`, `id="live-since" data-site="a.id"`, `id="live-list" class="live-list" data-site="a.id"`,
		`data-live-filter="all"`, `data-live-filter="attack"`, "data-live-pause", `id="live-state"`,
		`<script src="/static/live.js" defer></script>`, "tile-top",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	viewer := render(false, false)
	if strings.Contains(viewer, "live-list") || strings.Contains(viewer, "data-live-pause") {
		t.Error("no list without view_security")
	}
	if !strings.Contains(viewer, `id="live-since"`) || !strings.Contains(viewer, "/static/live.js") {
		t.Error("the counter is for every role")
	}
	if !strings.Contains(render(true, true), `id="origin-title"`) {
		t.Error("the 7 day range keeps the panel")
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

func TestGlobeScript(t *testing.T) {
	src, err := staticFS.ReadFile("static/map.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"prefers-reduced-motion", "guiGlobe", "visibilitychange", `|| "globe"`} {
		if !strings.Contains(string(src), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestLiveScript(t *testing.T) {
	src, err := staticFS.ReadFile("static/live.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"textContent", "document.hidden", "reply.serangan"} {
		if !strings.Contains(string(src), want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(string(src), "innerHTML") {
		t.Error("log text must never be parsed as HTML")
	}
}

// The globe sits at the top of the page, so a swipe on it must still scroll.
func TestGlobeLetsPhonesScroll(t *testing.T) {
	css, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	_, rule, _ := strings.Cut(string(css), "#origin-globe {")
	rule, _, _ = strings.Cut(rule, "}")
	if !strings.Contains(rule, "touch-action: pan-y") {
		t.Errorf("rule = %q", rule)
	}
}

// The result box is far above the buttons that fill it, so it must come into view.
func TestPoolResultScrollsIntoView(t *testing.T) {
	src, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, handler, _ := strings.Cut(string(src), `addEventListener("htmx:afterSwap", showPoolResult)`)
	if handler == "" || !strings.Contains(string(src), "scrollIntoView") {
		t.Error("an apply result must scroll into view")
	}
}
