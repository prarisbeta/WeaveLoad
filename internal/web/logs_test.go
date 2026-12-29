package web

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const logFixture = `Sep 25 09:00:00 haproxy-cni haproxy[100]: 10.0.0.2:2222 [25/Sep/2026:09:00:00.000] http_in http_oms/node1 0/0/0/1/1 404 200 - - ---- 1/1/0/0/0 0/0 "GET /missing HTTP/1.1"
Sep 25 09:05:00 haproxy-cni haproxy[100]: 10.0.0.3:3333 [25/Sep/2026:09:05:00.000] http_in http_oms/node2 0/0/0/2/2 500 100 - - ---- 1/1/0/0/0 0/0 "GET /err HTTP/1.1"
`

func writeLogFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "haproxy.log")
	if err := os.WriteFile(path, []byte(logFixture), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

// logNow is ten minutes after the first fixture line.
func logNow() time.Time { return time.Date(2026, 9, 25, 9, 10, 0, 0, time.Local) }

func logTemplates(t *testing.T) *template.Template {
	return mustParse(t, `{{define "logs.html"}}{{range .Lines}}{{.StatusCode}}:{{.Raw}}|{{end}}{{end}}`)
}

func TestLogHandler_ListsLines(t *testing.T) {
	h := &LogHandler{Path: writeLogFixture(t), Templates: logTemplates(t), Now: logNow}
	req := httptest.NewRequest(http.MethodGet, "/logs", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "404:") || !strings.Contains(rec.Body.String(), "500:") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

func TestLogHandler_FiltersByDate(t *testing.T) {
	h := &LogHandler{Path: writeLogFixture(t), Templates: logTemplates(t), Now: logNow}
	req := httptest.NewRequest(http.MethodGet, "/logs?date=2026-09-24", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	if strings.TrimSpace(rec.Body.String()) != "" {
		t.Errorf("expected no lines for a date with no entries, got %q", rec.Body.String())
	}
}

func TestLogHandler_FiltersByKeyword(t *testing.T) {
	h := &LogHandler{Path: writeLogFixture(t), Templates: logTemplates(t), Now: logNow}
	req := httptest.NewRequest(http.MethodGet, "/logs?q=node2", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !strings.Contains(rec.Body.String(), "500:") || strings.Contains(rec.Body.String(), "404:") {
		t.Errorf("body = %q", rec.Body.String())
	}
}

func TestLogHandler_InvalidDate_400(t *testing.T) {
	h := &LogHandler{Path: writeLogFixture(t), Templates: logTemplates(t), Now: logNow}
	req := httptest.NewRequest(http.MethodGet, "/logs?date=not-a-date", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestLogHandler_MissingFile_500(t *testing.T) {
	h := &LogHandler{Path: filepath.Join(t.TempDir(), "missing.log"), Templates: logTemplates(t), Now: logNow}
	req := httptest.NewRequest(http.MethodGet, "/logs", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func logBody(t *testing.T, target string, now func() time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "haproxy.log")
	line := func(at, host, uri string) string {
		return `Sep 25 09:00:00 lb haproxy[1]: 10.0.0.2:2222 [` + at + `] http_in http_a/n1 0/0/0/1/1 200 1 - - ---- 1/1/0/0/0 0/0 {` + host + `} "GET ` + uri + ` HTTP/1.1"` + "\n"
	}
	body := line("25/Sep/2026:07:00:00.000", "a.id", "/old") + line("25/Sep/2026:09:00:00.000", "a.id", "/mine") + line("25/Sep/2026:09:01:00.000", "b.id", "/other")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	SetShell(ShellSource{Sites: func() ([]string, error) { return []string{"a.id", "b.id"}, nil }})
	t.Cleanup(func() { SetShell(ShellSource{}) })
	h := &LogHandler{Path: path, Now: now, Templates: mustParse(t, `{{define "logs.html"}}off={{.RangeOff}} {{range .Lines}}{{.Path}};{{end}}{{end}}`)}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec.Body.String()
}

func TestLogHandler_SiteAndRange(t *testing.T) {
	for target, want := range map[string]string{
		"/logs":                    "off=false /other;/mine;/old;",
		"/logs?site=a.id":          "off=false /mine;/old;",
		"/logs?site=a.id&range=1h": "off=false /mine;",
		"/logs?date=2026-09-25&site=a.id&range=1h": "off=true /mine;/old;",
	} {
		if got := logBody(t, target, logNow); got != want {
			t.Errorf("%s = %q, want %q", target, got, want)
		}
	}
}
