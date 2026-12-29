package main

import (
	"html/template"
	"os"
	"regexp"
	"strings"
	"testing"

	"haproxy-gui/internal/web"
)

func TestGuide(t *testing.T) {
	tpl, err := template.New("").Funcs(web.TemplateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tpl.ExecuteTemplate(&b, "guide_content", map[string]any{"Language": "id"}); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"Aktifkan pencatatan lapisan", "Aktifkan penegakan blokir", "Sambungkan firewall web",
		"Batas laju", "KONSOLGW_GEOIP", `href="/security/challenge/guide"`} {
		if !strings.Contains(got, want) {
			t.Errorf("guide misses %q", want)
		}
	}
	if strings.Contains(got, "style=") {
		t.Error("inline style")
	}
	// Every table-of-contents link has its section.
	for _, m := range regexp.MustCompile(`href="#([a-z-]+)"`).FindAllStringSubmatch(got, -1) {
		if !strings.Contains(got, `id="`+m[1]+`"`) {
			t.Errorf("no section %q", m[1])
		}
	}
	raw, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `mux.Handle("GET /guide", chain(http.HandlerFunc(challenge.GuideAll), requireAuth))`) {
		t.Error("no /guide route")
	}
}
