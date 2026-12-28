package main

import (
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// cssTokens returns the "--name: #rrggbb" declarations of the block that
// starts with selector.
func cssTokens(t *testing.T, css, selector string) map[string]string {
	t.Helper()
	i := strings.Index(css, "\n"+selector+" {")
	if i < 0 {
		t.Fatalf("app.css has no %q block", selector)
	}
	block := css[i:]
	block = block[:strings.Index(block, "\n}")]
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(--[a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b`).FindAllStringSubmatch(block, -1) {
		out[m[1]] = m[2]
	}
	return out
}

func luminance(hex string) float64 {
	channel := func(s string) float64 {
		n, _ := strconv.ParseUint(s, 16, 8)
		c := float64(n) / 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(hex[1:3]) + 0.7152*channel(hex[3:5]) + 0.0722*channel(hex[5:7])
}

func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func TestAppCSS_Contrast(t *testing.T) {
	raw, err := os.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := "\n" + strings.ReplaceAll(string(raw), "\r\n", "\n")
	pairs := [][2]string{
		{"--ink", "--bg"}, {"--ink", "--surface"}, {"--ink-muted", "--bg"}, {"--ink-muted", "--surface"},
		{"--accent", "--surface"}, {"--accent-ink", "--accent"},
		{"--ok", "--surface"}, {"--warn", "--surface"}, {"--bad", "--surface"},
	}
	for _, theme := range []string{":root", `[data-theme="light"]`} {
		tok := cssTokens(t, css, theme)
		for _, p := range pairs {
			fg, bg := tok[p[0]], tok[p[1]]
			if fg == "" || bg == "" {
				t.Errorf("%s: %s or %s is not a #rrggbb token", theme, p[0], p[1])
				continue
			}
			if got := contrast(fg, bg); got < 4.5 {
				t.Errorf("%s: %s on %s = %.2f, want >= 4.5", theme, p[0], p[1], got)
			}
		}
	}
}

// TestTemplates_NoRawColour keeps colour in app.css tokens. The error-page
// preview imitates the visitor's browser and is exempt.
func TestTemplates_NoRawColour(t *testing.T) {
	colour := regexp.MustCompile(`(^|[^&])#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b|rgba?\(`)
	files, err := filepath.Glob("templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		preview := false
		for i, line := range strings.Split(string(raw), "\n") {
			switch {
			case strings.Contains(line, "<!-- preview:start -->"):
				preview = true
			case strings.Contains(line, "<!-- preview:end -->"):
				preview = false
			case !preview && colour.MatchString(line):
				t.Errorf("%s:%d raw colour: %s", path, i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestLayout_LinksStylesheet(t *testing.T) {
	for _, name := range []string{"layout.html", "login.html"} {
		raw, err := os.ReadFile("templates/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `href="{{asset "app.css"}}"`) {
			t.Errorf("%s does not link app.css", name)
		}
		if strings.Contains(string(raw), "<style>") {
			t.Errorf("%s still has a <style> block", name)
		}
	}
}

func TestStatic_AppCSSServed(t *testing.T) {
	rec := httptest.NewRecorder()
	http.StripPrefix("/static/", http.FileServerFS(staticFiles())).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/app.css", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("GET /static/app.css = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestStatic_FontServed(t *testing.T) {
	rec := httptest.NewRecorder()
	http.StripPrefix("/static/", http.FileServerFS(staticFiles())).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/plus-jakarta-sans.woff2", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "font/woff2" {
		t.Fatalf("font = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	css, err := os.ReadFile("static/app.css")
	if err != nil || !strings.Contains(string(css), "font-display: swap") {
		t.Fatalf("app.css lacks font-display: swap (%v)", err)
	}
}
