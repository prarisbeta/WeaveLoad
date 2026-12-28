package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// reqLine is one access-log line accepted at the given time of 25 Sep 2026.
func reqLine(at, uri string) string {
	return `Sep 25 lb haproxy[1]: 10.0.0.2:2222 [25/Sep/2026:` + at + `.000] http_in http_a/n1 0/0/0/1/1 200 1 - - ---- 1/1/0/0/0 0/0 "GET ` + uri + ` HTTP/1.1"`
}

func pageFor(t *testing.T, h http.Handler, target, body string, setPath func(string)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "h.log")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	setPath(path)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec.Body.String()
}

func reviewLogs(t *testing.T, target, body string) string {
	h := &LogHandler{Now: logNow, Templates: mustParse(t, `{{define "logs.html"}}since={{.Since}} empty={{.Empty}} from={{.Chart.FirstX}} {{range .Lines}}{{.Raw}};{{end}}{{end}}`)}
	return pageFor(t, h, target, body, func(p string) { h.Path = p })
}

func TestReview_LogsChartStartsWithData(t *testing.T) {
	got := reviewLogs(t, "/logs", reqLine("09:00:00", "/a")+"\n")
	if !strings.Contains(got, "since=09:00 ") || strings.Contains(got, "from=0 ") {
		t.Fatalf("log younger than the window: %.80s", got)
	}
}

func TestReview_LogsKeepHaproxyMessages(t *testing.T) {
	got := reviewLogs(t, "/logs", reqLine("09:00:00", "/a")+"\nSep 25 lb haproxy[1]: Server http_a/n1 is DOWN\n")
	if !strings.Contains(got, "is DOWN") {
		t.Fatalf("server message lost: %.200s", got)
	}
}

func TestReview_EmptyLogSaysSo(t *testing.T) {
	if got := reviewLogs(t, "/logs", ""); !strings.Contains(got, "empty=true") {
		t.Errorf("logs: %.80s", got)
	}
	h := &TrafficHandler{Now: logNow, Templates: mustParse(t, `{{define "traffic.html"}}empty={{.Empty}}{{end}}`)}
	if got := pageFor(t, h, "/traffic", "", func(p string) { h.LogPath = p }); got != "empty=true" {
		t.Errorf("traffic: %q", got)
	}
}

func TestReview_DataInTheLastBucketOnly(t *testing.T) {
	counts := make([]int, 96)
	counts[95] = 40
	c := chartFromSeries(counts, nil, "x", 95)
	if c.FirstX != chartW || c.Avg != 40 || len(c.Cols) != 1 {
		t.Fatalf("FirstX=%d Avg=%d cols=%d", c.FirstX, c.Avg, len(c.Cols))
	}
}

func TestReview_LinksKeepKeywordAndDate(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/logs?q=node2&date=2026-09-25", nil)
	c := Chrome{Active: "logs"}.WithScope(Scope{Range: "1h"}).Keeping(r, "q", "date")
	if got := c.RangeLink("24h"); !strings.Contains(got, "q=node2") || !strings.Contains(got, "range=24h") {
		t.Errorf("range link %q", got)
	}
	if got := c.SiteLink("a.id"); got != "/logs?date=2026-09-25&q=node2&site=a.id" {
		t.Errorf("site link %q", got)
	}
}

func TestReview_NoLinksToForbiddenPages(t *testing.T) {
	for file, c := range map[string]struct {
		href string
		cap  string
	}{"queue.html": {`href="/config/error-pages`, "manage_config"}, "fleet.html": {`href="/fleet/setup"`, "manage_settings"}} {
		raw, err := os.ReadFile("../../cmd/haproxy-gui/templates/" + file)
		if err != nil {
			t.Fatal(err)
		}
		links := strings.Count(string(raw), c.href)
		if guards := strings.Count(string(raw), `.User.Role.Can "`+c.cap+`"`); links == 0 || guards < links {
			t.Errorf("%s: %d links, %d guards", file, links, guards)
		}
	}
}
