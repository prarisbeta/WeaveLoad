package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"haproxy-gui/internal/certs"
	"haproxy-gui/internal/cfgfile"
)

const domainWebCfg = `global
    daemon

backend https_cz_palapacloud
    http-check send meth GET uri / ver HTTP/1.1 hdr Host clientzone.palapacloud.id
    server node1 116.66.206.29:443 ssl verify none sni str(clientzone.palapacloud.id) check check-ssl check-sni clientzone.palapacloud.id

backend http_cz_palapacloud
    http-check send meth GET uri / ver HTTP/1.1 hdr Host clientzone.palapacloud.id
    server node1 116.66.206.29:80 check

backend https_other
    http-check send meth GET uri / ver HTTP/1.1 hdr Host other.example.com
    server a 10.0.0.1:443 check
`

type fakeMaps struct {
	calls   []string
	cs      *fakeConfigStore
	applied []bool // whether the config had been applied when each call happened
	failAdd bool
}

func (f *fakeMaps) note(c string) {
	f.calls = append(f.calls, c)
	f.applied = append(f.applied, f.cs.appliedPath != "")
}

func (f *fakeMaps) AddMapEntry(m, k, v string) error {
	f.note("add " + filepath.Base(m) + " " + k + " " + v)
	if f.failAdd {
		return os.ErrInvalid
	}
	return nil
}

func (f *fakeMaps) SetMapEntry(m, k, v string) error {
	f.note("set " + filepath.Base(m) + " " + k + " " + v)
	if f.failAdd {
		return os.ErrInvalid
	}
	return nil
}

func (f *fakeMaps) DelMapEntry(m, k string) error {
	f.note("del " + filepath.Base(m) + " " + k)
	return nil
}

func (f *fakeMaps) AddACLEntry(m, k string) error { return f.AddMapEntry(m, k, "1") }
func (f *fakeMaps) DelACLEntry(m, k string) error { return f.DelMapEntry(m, k) }

type domainEnv struct {
	svc               *PoolService
	cs                *fakeConfigStore
	maps              *fakeMaps
	httpMap, httpsMap string
}

func newDomainEnv(t *testing.T) *domainEnv {
	t.Helper()
	dir := t.TempDir()
	e := &domainEnv{httpMap: filepath.Join(dir, "hosts_http.map"), httpsMap: filepath.Join(dir, "hosts_https.map")}
	write := func(p, c string) {
		if err := os.WriteFile(p, []byte(c), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(e.httpsMap, "clientzone.palapacloud.id https_cz_palapacloud\nother.example.com https_other\n")
	write(e.httpMap, "clientzone.palapacloud.id http_cz_palapacloud\n")
	e.cs = &fakeConfigStore{active: domainWebCfg + "\ndefaults\n    mode http\n", validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	e.maps = &fakeMaps{cs: e.cs}
	e.svc = newPoolService(t, e.cs, &fakeAudit{})
	e.svc.Maps, e.svc.HTTPMap, e.svc.HTTPSMap = e.maps, e.httpMap, e.httpsMap
	return e
}

func (e *domainEnv) post(h http.Handler, action string, form url.Values) string {
	rec := serve(h, "POST /api/pools/{name}/domains/"+action, adminReq(http.MethodPost, "/api/pools/https_cz_palapacloud/domains/"+action, form))
	return rec.Body.String()
}

func (e *domainEnv) file(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var renameForm = url.Values{"op": {"rename"}, "old": {"clientzone.palapacloud.id"}, "new": {"cacti-clone.cni.net.id"}}

func TestPoolDomainPreview_RenameShowsEverythingAndChangesNothing(t *testing.T) {
	e := newDomainEnv(t)
	body := e.post(&PoolDomainPreview{e.svc}, "preview", renameForm)
	if !strings.Contains(body, "op=rename err= ops=4") || !strings.Contains(body, "changes=3") || !strings.Contains(body, "ok=true") {
		t.Fatalf("plan = %s", body)
	}
	for _, want := range []string{
		"(Daftar HTTPS: hapus clientzone.palapacloud.id)",
		"(Daftar HTTPS: arahkan cacti-clone.cni.net.id ke https_cz_palapacloud)",
		"(Daftar HTTP: arahkan cacti-clone.cni.net.id ke http_cz_palapacloud)",
		"W:Server tujuan harus mau melayani nama cacti-clone.cni.net.id",
		"W:DNS cacti-clone.cni.net.id harus menunjuk",
		"W:Pemeriksaan kesehatan server",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("preview lacks %q:\n%s", want, body)
		}
	}
	if len(e.cs.savedDrafts) != 0 || len(e.maps.calls) != 0 || strings.Contains(e.file(t, e.httpsMap), "cacti-clone") {
		t.Error("a preview must change nothing")
	}
}

func TestPoolDomainApply_RenameChangesConfigFirstThenTheMaps(t *testing.T) {
	e := newDomainEnv(t)
	body := e.post(&PoolDomainApply{e.svc}, "apply", renameForm)
	if !strings.Contains(body, "ok=true") {
		t.Fatalf("result = %s", body)
	}
	if len(e.cs.savedDrafts) != 1 {
		t.Fatalf("drafts = %d, want one applied config", len(e.cs.savedDrafts))
	}
	d := e.cs.savedDrafts[0]
	pools := d[strings.Index(d, "backend https_cz_palapacloud"):strings.Index(d, "backend https_other")]
	if strings.Contains(pools, "clientzone") || !strings.Contains(pools, "sni str(cacti-clone.cni.net.id)") {
		t.Errorf("both twin pools must carry the new name:\n%s", pools)
	}
	if !strings.Contains(d, "hdr Host other.example.com") {
		t.Error("an unrelated pool was touched")
	}
	if len(e.maps.calls) == 0 {
		t.Fatal("no map operations ran")
	}
	for i, applied := range e.maps.applied {
		if !applied {
			t.Errorf("map call %d (%s) ran before the config was applied", i, e.maps.calls[i])
		}
	}
	https, http := e.file(t, e.httpsMap), e.file(t, e.httpMap)
	if strings.Contains(https, "clientzone") || !strings.Contains(https, "cacti-clone.cni.net.id https_cz_palapacloud") || !strings.Contains(https, "other.example.com https_other") {
		t.Errorf("https map = %q", https)
	}
	if strings.Contains(http, "clientzone") || !strings.Contains(http, "cacti-clone.cni.net.id http_cz_palapacloud") {
		t.Errorf("http map = %q", http)
	}
}

func TestPoolDomainApply_ARejectedConfigLeavesTheMapsAlone(t *testing.T) {
	e := newDomainEnv(t)
	e.cs.validateRes = cfgfile.ValidateResult{OK: false, Output: "boom"}
	body := e.post(&PoolDomainApply{e.svc}, "apply", renameForm)
	if strings.Contains(body, "ok=true") {
		t.Fatalf("a rejected config must not report success: %s", body)
	}
	if len(e.maps.calls) != 0 || !strings.Contains(e.file(t, e.httpsMap), "clientzone.palapacloud.id https_cz_palapacloud") {
		t.Errorf("maps changed although the config was refused: calls=%v", e.maps.calls)
	}
}

func TestPoolDomainApply_AMapFailureAfterTheConfigIsReportedPlainly(t *testing.T) {
	e := newDomainEnv(t)
	e.maps.failAdd = true
	body := e.post(&PoolDomainApply{e.svc}, "apply", renameForm)
	if strings.Contains(body, "ok=true") || !strings.Contains(body, "Sebagian perubahan gagal") || !strings.Contains(body, "Konfigurasi HAProxy sudah diterapkan") {
		t.Errorf("body = %s", body)
	}
}

func TestPoolDomain_AddNeedsNoConfigChangeAndKeepsTheOldName(t *testing.T) {
	e := newDomainEnv(t)
	form := url.Values{"op": {"add"}, "new": {"Cacti-Clone.CNI.net.id "}}
	body := e.post(&PoolDomainApply{e.svc}, "apply", form)
	if !strings.Contains(body, "ok=true") {
		t.Fatalf("result = %s", body)
	}
	if len(e.cs.savedDrafts) != 0 {
		t.Error("adding a domain must not rewrite the config")
	}
	if got := e.file(t, e.httpsMap); !strings.Contains(got, "clientzone.palapacloud.id") || !strings.Contains(got, "cacti-clone.cni.net.id https_cz_palapacloud") {
		t.Errorf("https map = %q (host was not lower-cased and trimmed, or the old name was lost)", got)
	}
}

func TestPoolDomain_Remove(t *testing.T) {
	e := newDomainEnv(t)
	prev := e.post(&PoolDomainPreview{e.svc}, "preview", url.Values{"op": {"remove"}, "old": {"clientzone.palapacloud.id"}})
	if !strings.Contains(prev, "Ini domain terakhir") {
		t.Errorf("removing the last domain must warn:\n%s", prev)
	}
	e.post(&PoolDomainApply{e.svc}, "apply", url.Values{"op": {"remove"}, "old": {"clientzone.palapacloud.id"}})
	if strings.Contains(e.file(t, e.httpsMap), "clientzone") || strings.Contains(e.file(t, e.httpMap), "clientzone") {
		t.Error("the domain is still routed")
	}
	if !strings.Contains(e.file(t, e.httpsMap), "other.example.com https_other") {
		t.Error("another site's domain was removed")
	}
}

func TestPoolDomain_Refusals(t *testing.T) {
	e := newDomainEnv(t)
	cases := map[string]struct {
		form url.Values
		want string
	}{
		"invalid":   {url.Values{"op": {"add"}, "new": {"not a domain"}}, "bukan nama domain yang valid"},
		"in use":    {url.Values{"op": {"add"}, "new": {"other.example.com"}}, "sudah dipakai kelompok https_other"},
		"same":      {url.Values{"op": {"rename"}, "old": {"clientzone.palapacloud.id"}, "new": {"clientzone.palapacloud.id"}}, "sama dengan nama lama"},
		"not mine":  {url.Values{"op": {"rename"}, "old": {"other.example.com"}, "new": {"x.example.com"}}, "tidak terdaftar di kelompok"},
		"duplicate": {url.Values{"op": {"add"}, "new": {"clientzone.palapacloud.id"}}, "sudah terdaftar di kelompok ini"},
		"no op":     {url.Values{"new": {"x.example.com"}}, "Pilih salah satu"},
	}
	for name, c := range cases {
		body := e.post(&PoolDomainPreview{e.svc}, "preview", c.form)
		if !strings.Contains(body, c.want) {
			t.Errorf("%s: preview = %s, want %q", name, body, c.want)
		}
		if len(e.maps.calls) != 0 || len(e.cs.savedDrafts) != 0 {
			t.Fatalf("%s: a refused plan changed something", name)
		}
	}
	e.svc.Maps = nil
	if body := e.post(&PoolDomainPreview{e.svc}, "preview", renameForm); !strings.Contains(body, "belum tersedia") {
		t.Errorf("without a socket the panel must say so: %s", body)
	}
}

func TestPoolDomainsFragmentAndListColumn(t *testing.T) {
	e := newDomainEnv(t)
	rec := serve(&PoolDomainsFragment{e.svc}, "GET /pools/{name}/domains", adminReq(http.MethodGet, "/pools/https_cz_palapacloud/domains", nil))
	if got := rec.Body.String(); !strings.Contains(got, "DOMAINS https_cz_palapacloud [clientzone.palapacloud.id] admin=true") {
		t.Errorf("fragment = %s", got)
	}
	by := e.svc.domainsByBase()
	if len(by["cz_palapacloud"]) != 1 || by["other"][0] != "other.example.com" {
		t.Errorf("domainsByBase = %v", by)
	}
}

func TestCertCoversWildcardOnlyOneLabelDeep(t *testing.T) {
	c := certs.Info{CommonName: "*.cni.net.id", DNSNames: []string{"cni.net.id"}}
	for host, want := range map[string]bool{"cacti-clone.cni.net.id": true, "cni.net.id": true, "a.b.cni.net.id": false, "cni.net.id.evil.com": false, "other.id": false} {
		if got := certCovers(c, host); got != want {
			t.Errorf("certCovers(%q) = %v, want %v", host, got, want)
		}
	}
}
