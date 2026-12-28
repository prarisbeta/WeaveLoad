package main

import (
	"html/template"
	"os"
	"strings"
	"testing"

	"haproxy-gui/internal/web"
)

func TestChallengeTemplate(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	render := func(data map[string]any) string {
		data["Language"] = "id"
		var b strings.Builder
		if err := tpl.ExecuteTemplate(&b, "challenge_content", data); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	rows := []map[string]any{{"Domain": "a.test", "Mode": "log", "Day": 7}}
	got := render(map[string]any{"Rows": rows, "CanSave": true, "Exempt": "/api/\n"})
	for _, want := range []string{`action="/api/challenge"`, `name="domain:a.test"`, `value="log" selected`, `name="exempt"`, "/api/", `name="confirm_check"`, ">7<", "headless", "dipalsukan"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(got, "style=") {
		t.Error("inline style")
	}
	if view := render(map[string]any{"Rows": rows}); strings.Contains(view, `action="/api/challenge"`) || strings.Contains(view, "<select") {
		t.Error("a viewer gets the form")
	}
}

func TestChallengeRoutePermissions(t *testing.T) {
	raw, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`mux.Handle("GET /security/challenge", chain(http.HandlerFunc(challenge.Page), requireAuth, requireViewSecurity))`,
		`mux.Handle("POST /api/challenge", chain(http.HandlerFunc(challenge.Save), requireAuth, requireManageConfig, auth.RequireCSRF))`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("routes.go misses %s", want)
		}
	}
}
