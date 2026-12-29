package web

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeMaps(t *testing.T, httpBody, httpsBody string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	h, s := filepath.Join(dir, "hosts_http.map"), filepath.Join(dir, "hosts_https.map")
	for p, body := range map[string]string{h: httpBody, s: httpsBody} {
		if body == "" {
			continue
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h, s
}

func TestSiteList(t *testing.T) {
	h, s := writeMaps(t, "# comment\nB.id http_b\na.id http_a\n", "a.id:443 https_a\n")
	got, err := NewSiteList(h, s, time.Now).List()
	if err != nil || !reflect.DeepEqual(got, []string{"a.id", "b.id"}) {
		t.Fatalf("List = %v, %v", got, err)
	}
	h, s = writeMaps(t, "", "")
	if _, err := NewSiteList(h, s, time.Now).List(); err == nil {
		t.Fatal("both maps missing must be an error")
	}
	h, s = writeMaps(t, "", "c.id https_c\n")
	if got, err := NewSiteList(h, s, time.Now).List(); err != nil || !reflect.DeepEqual(got, []string{"c.id"}) {
		t.Fatalf("one map missing: %v, %v", got, err)
	}
}

func TestParseScope(t *testing.T) {
	sites := []string{"oms.cni.net.id"}
	parse := func(q string) Scope { return ParseScope(httptest.NewRequest("GET", "/traffic"+q, nil), sites) }
	for q, want := range map[string]Scope{
		"":                         {Range: "24h", Window: 24 * time.Hour, Step: 15 * time.Minute},
		"?range=1h":                {Range: "1h", Window: time.Hour, Step: time.Minute},
		"?range=7d":                {Range: "24h", Window: 24 * time.Hour, Step: 15 * time.Minute},
		"?site=OMS.CNI.NET.ID:443": {Range: "24h", Window: 24 * time.Hour, Step: 15 * time.Minute, Site: "oms.cni.net.id"},
		"?site=evil.example":       {Range: "24h", Window: 24 * time.Hour, Step: 15 * time.Minute, Unknown: true},
	} {
		if got := parse(q); got != want {
			t.Errorf("ParseScope(%q) = %+v, want %+v", q, got, want)
		}
	}
}

func TestScopeLink(t *testing.T) {
	if got := (Scope{Site: "a.id", Range: "1h"}).Link("/logs"); got != "/logs?range=1h&site=a.id" {
		t.Errorf("Link = %q", got)
	}
	if got := (Scope{Range: "24h"}).Link("/logs"); got != "/logs" {
		t.Errorf("default Link = %q", got)
	}
}

func TestChromeSiteLink(t *testing.T) {
	c := Chrome{Active: "pools", Scope: Scope{Range: "24h"}}
	if got := c.SiteLink("a.id"); got != "/traffic?site=a.id" {
		t.Errorf("unscoped page: %q", got)
	}
	on := Chrome{Active: "logs"}.WithScope(Scope{Range: "1h", Site: "b.id"})
	if got := on.SiteLink("a.id"); got != "/logs?range=1h&site=a.id" {
		t.Errorf("scoped page: %q", got)
	}
	if got := on.SiteLink(""); got != "/logs?range=1h" {
		t.Errorf("all sites: %q", got)
	}
}

func TestDomainsHandler(t *testing.T) {
	h, s := writeMaps(t, "a.id http_a\ngone.id http_gone\n", "a.id https_a\n")
	cfg := "backend http_a\n    server n1 10.0.0.1:80 check\n\nbackend https_a\n    server n1 10.0.0.1:443 check\n    server n2 10.0.0.2:443 check\n"
	stat := "# pxname,svname,status,weight,check_status,last_chk,scur\nhttp_a,n1,UP,1,L4OK,,0\nhttps_a,n1,UP,1,L4OK,,0\nhttps_a,n2,DOWN,1,L4CON,,0\n"
	handler := &DomainsHandler{
		PoolService: &PoolService{Config: &fakeConfigStore{active: cfg}, Stats: fakeStats{body: stat}, HTTPMap: h, HTTPSMap: s},
	}
	handler.Templates = mustParse(t, `{{define "domains.html"}}{{range .Rows}}[{{.Domain}} {{.HTTPPool}} {{.HTTPSPool}} {{.Up}}/{{.Total}} {{.Missing}}]{{end}}{{end}}`)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/domains", nil))
	for _, want := range []string{"[a.id http_a https_a 2/3 false]", "[gone.id http_gone  0/0 true]"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("body %q lacks %q", rec.Body.String(), want)
		}
	}
}
