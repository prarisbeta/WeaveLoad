package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/cachelog"
	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/runtime"
)

const cachePageCfg = "defaults\n    mode http\n\nbackend https_oms\n    server node1 10.0.0.1:443\n"

func newCachePage(t *testing.T, cs *fakeConfigStore, audit *fakeAudit) *CachePage {
	t.Helper()
	svc := newPoolService(t, cs, audit)
	tpl := mustParse(t, `{{define "cache.html"}}PAGE{{range .Pools}} [{{.Name}} {{.State}}]{{end}} log={{.LogError}} socket={{.ShowError}}{{end}}
{{define "cache_preview.html"}}PREVIEW ok={{.Validation.OK}} err={{.Error}} {{.Config}}{{end}}
{{define "cache_files.html"}}{{range .Rows}}{{if .Link}}<a href="{{.Link}}">open</a>{{end}}{{.Host}}{{.Path}};{{end}}{{end}}`)
	return &CachePage{Service: svc, Templates: tpl, LogPath: t.TempDir() + "/missing.log",
		Show: func() (map[string]runtime.CacheUse, error) { return nil, errors.New("socket mati") }}
}

func cacheForm() url.Values {
	return url.Values{"cache": {"1"}, "size": {"16"}, "object": {"512"}, "age": {"3600"},
		"ext": {".css", ".js"}, "domains": {"a.id\nb.id"}}
}

func postCache(h http.HandlerFunc, path, pool string, form url.Values) *httptest.ResponseRecorder {
	req := adminReq(http.MethodPost, path, form)
	req.SetPathValue("pool", pool)
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestCacheSave_AppliesAndAudits(t *testing.T) {
	cs := &fakeConfigStore{active: cachePageCfg, validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	audit := &fakeAudit{}
	rec := postCache(newCachePage(t, cs, audit).Save, "/api/cache/https_oms", "https_oms", cacheForm())
	if rec.Code != http.StatusSeeOther || len(cs.savedDrafts) != 1 || !strings.Contains(cs.savedDrafts[0], "cache gui_https_oms") ||
		!strings.Contains(cs.savedDrafts[0], "-m str a.id b.id") {
		t.Fatalf("code=%d drafts=%v", rec.Code, cs.savedDrafts)
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "cache.set" {
		t.Errorf("audit = %+v", audit.entries)
	}
}

func TestCacheSave_InvalidKeepsConfig(t *testing.T) {
	cs := &fakeConfigStore{active: cachePageCfg}
	form := cacheForm()
	form.Set("size", "9999")
	rec := postCache(newCachePage(t, cs, &fakeAudit{}).Save, "/api/cache/https_oms", "https_oms", form)
	notice := ""
	for _, c := range rec.Result().Cookies() {
		notice, _ = url.QueryUnescape(c.Value)
	}
	if !strings.HasPrefix(notice, "Gagal: ukuran") || len(cs.savedDrafts) != 0 || cs.appliedPath != "" {
		t.Errorf("notice=%q drafts=%v", notice, cs.savedDrafts)
	}
}

func TestCacheFlush_AppliesActiveConfig(t *testing.T) {
	cs := &fakeConfigStore{active: cachePageCfg, validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	audit := &fakeAudit{}
	rec := postCache(newCachePage(t, cs, audit).Flush, "/api/cache/flush", "", url.Values{})
	if rec.Code != http.StatusSeeOther || len(cs.savedDrafts) != 1 || !strings.Contains(cs.savedDrafts[0], "backend https_oms") {
		t.Fatalf("code=%d drafts=%v", rec.Code, cs.savedDrafts)
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "cache.flush" {
		t.Errorf("audit = %+v", audit.entries)
	}
}

func TestCachePage_SocketErrorStillRenders(t *testing.T) {
	rec := httptest.NewRecorder()
	newCachePage(t, &fakeConfigStore{active: cachePageCfg}, &fakeAudit{}).Page(rec, adminReq(http.MethodGet, "/cache", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "[https_oms Mati]") || !strings.Contains(body, "socket=socket mati") {
		t.Errorf("code=%d body=%s", rec.Code, body)
	}
}

func TestFilterCacheFiles(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 12, 30, h, 0, 0, 0, time.UTC) }
	files := []cachelog.File{
		{Host: "a.id", Path: "/a.css", Ext: ".css", Hits: 1, Size: 30, Last: at(3)},
		{Host: "a.id", Path: "/b.js", Ext: ".js", Hits: 3, Size: 10, Last: at(1)},
		{Host: "b.id", Path: "/A2.css", Ext: ".css", Hits: 2, Size: 20, Last: at(2)},
	}
	paths := func(q, host, ext, by string, page int) string {
		rows, _ := filterCacheFiles(files, q, host, ext, by, page)
		var p []string
		for _, f := range rows {
			p = append(p, f.Path)
		}
		return strings.Join(p, " ")
	}
	for _, c := range []struct{ got, want string }{
		{paths("", "", "", "", 1), "/b.js /A2.css /a.css"},
		{paths("", "", "", "size", 1), "/a.css /A2.css /b.js"},
		{paths("", "", "", "last", 1), "/a.css /A2.css /b.js"},
		{paths("a", "", "", "", 1), "/A2.css /a.css"},
		{paths("", "a.id", ".css", "", 1), "/a.css"},
		{paths("", "", "", "", 99), "/b.js /A2.css /a.css"},
		{paths("zzz", "", "", "", 1), ""},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	many := slices.Repeat(files[:1], 120)
	if rows, pages := filterCacheFiles(many, "", "", "", "", 3); len(rows) != 20 || pages != 3 {
		t.Errorf("paging: %d rows, %d pages", len(rows), pages)
	}
}

func TestCacheFiles_HostileHostHasNoLink(t *testing.T) {
	if got := fileLink(true, `evil.com"><script>`, "/a.css"); got != "" {
		t.Errorf("link %q", got)
	}
	if got := fileLink(true, "a.id", "/x y.css#f"); got != "https://a.id/x%20y.css%23f" {
		t.Errorf("link %q", got)
	}
}
