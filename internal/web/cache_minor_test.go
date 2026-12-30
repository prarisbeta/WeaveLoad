package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestFileLink(t *testing.T) {
	for _, c := range []struct {
		tls        bool
		path, want string
	}{
		{true, "/a%20b.css", "https://a.id/a%20b.css"},
		{false, "/a.css", "http://a.id/a.css"},
		{true, "/100%.css", "https://a.id/100%25.css"},
	} {
		if got := fileLink(c.tls, "a.id", c.path); got != c.want {
			t.Errorf("fileLink(%v, %q) = %q, want %q", c.tls, c.path, got, c.want)
		}
	}
}

// A pool whose config names no host still has the domains the maps send it.
func TestCachePage_DomainsFromMaps(t *testing.T) {
	p := newCachePage(t, &fakeConfigStore{active: cachePageCfg}, &fakeAudit{})
	p.Templates = mustParse(t, `{{define "cache.html"}}{{range .Pools}}{{range .Known}}[{{.}}]{{end}}{{end}}{{end}}`)
	m := t.TempDir() + "/hosts.map"
	if err := os.WriteFile(m, []byte("oms.cni.net.id https_oms\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Service.HTTPMap, p.Service.HTTPSMap = m, m
	rec := httptest.NewRecorder()
	p.Page(rec, adminReq(http.MethodGet, "/cache", nil))
	if !strings.Contains(rec.Body.String(), "[oms.cni.net.id]") {
		t.Errorf("body %q", rec.Body.String())
	}
}
