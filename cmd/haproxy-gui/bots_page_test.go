package main

import (
	"html/template"
	"os"
	"strings"
	"testing"

	"haproxy-gui/internal/web"
)

func TestBotsTemplate(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(data map[string]any) string {
		data["Language"] = "id"
		var b strings.Builder
		if err := tpl.ExecuteTemplate(&b, "bots_content", data); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	rows := []map[string]any{{"Name": "Googlebot", "Token": "googlebot", "Action": "log", "Search": true, "Day": 3, "Week": 9}}
	got := render(map[string]any{"Rows": rows, "CanSave": true})
	for _, want := range []string{`action="/api/bots"`, `name="bot:Googlebot"`, `value="log" selected`, `name="confirm_search"`, "hasil pencarian", "mudah dipalsukan", ">9<"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(got, "style=") {
		t.Error("inline style")
	}
	if view := render(map[string]any{"Rows": rows}); strings.Contains(view, `action="/api/bots"`) || strings.Contains(view, "<select") {
		t.Error("a viewer gets the form")
	}
	if off := render(map[string]any{"Rows": rows, "NoCapture": true}); !strings.Contains(off, "capture request header User-Agent") || strings.Contains(off, ">9<") {
		t.Error("without capture the counts must give way to the explanation")
	}
}

func TestBotsRoutePermissions(t *testing.T) {
	raw, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`mux.Handle("GET /security/bots", chain(http.HandlerFunc(bots.Page), requireAuth, requireViewSecurity))`,
		`mux.Handle("POST /api/bots", chain(http.HandlerFunc(bots.Save), requireAuth, requireManageConfig, auth.RequireCSRF))`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("routes.go misses %s", want)
		}
	}
}
