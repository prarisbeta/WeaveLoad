package main

import (
	"bytes"
	"html/template"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
	"haproxy-gui/internal/web"
)

func renderSummary(t *testing.T, role store.Role) string {
	t.Helper()
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	at := time.Now().Add(-time.Minute)
	err = db.SaveRollup(store.RollupBatch{
		Counts: []store.RollupCount{{Bucket: at.Truncate(5 * time.Minute), Site: "a.id", Layer: "ip", Outcome: "denied", N: 3}},
		Top:    []store.RollupTop{{Hour: at.Truncate(time.Hour), Site: "a.id", Dim: "page", Value: `/<script>`, Outcome: "denied", Layer: "ip", N: 3}},
		Events: []store.RollupEvent{{Bucket: at, Last: at, Site: "a.id", IP: "203.0.113.9", Layer: "ip", Path: "/x", Outcome: "denied", N: 3}},
	}, store.RollupState{FileID: "x"})
	if err != nil {
		t.Fatal(err)
	}
	b := &web.SummaryBuilder{Rollup: db, Config: fileConfig{content: "frontend http_in\n    bind :80\n    filter spoe engine coraza config /etc/haproxy/waf.cfg\n    http-request set-var(txn.gui_ip) src # haproxy-gui:layer\n"}}
	r := httptest.NewRequest("GET", "/?top=page", nil)
	c := web.Chrome{Active: "dashboard", User: store.User{Role: role}}.WithScope(web.ParseScope(r, nil, "7d"))
	var out bytes.Buffer
	if err := tpl.ExecuteTemplate(&out, "summary_content", b.Build(r, c)); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestSummaryTemplate(t *testing.T) {
	got := renderSummary(t, store.RoleSuperAdmin)
	for _, want := range []string{"permintaan dihentikan", "Belum aktif", "203.0.113.9", "/security/ip/", "/&lt;script&gt;"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(got, "style=") {
		t.Error("style attribute")
	}
	viewer := renderSummary(t, store.RoleViewer)
	for _, never := range []string{"203.0.113.9", `href="/security`, "Aktifkan pencatatan"} {
		if strings.Contains(viewer, never) {
			t.Errorf("viewer sees %q", never)
		}
	}
}

func TestSummaryCanTurnMarksOff(t *testing.T) {
	got := renderSummary(t, store.RoleSuperAdmin)
	// The switch sits apart from the layers, not glued to the last row.
	for _, want := range []string{`class="flow-foot"`, `action="/api/layers/disable"`, "Temuan ada di halaman WAF"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(renderSummary(t, store.RoleViewer), "/api/layers/disable") {
		t.Error("viewer can turn marks off")
	}
}

func TestSummaryWAFHintOnlyForWAF(t *testing.T) {
	raw, err := templatesFS.ReadFile("templates/summary.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `(eq .State "watch") (eq .Code "waf")`) {
		t.Error("the WAF page hint would show for other layers too")
	}
}
