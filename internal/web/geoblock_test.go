package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

type fakeGeoLists struct {
	loaded bool
	byCode map[string][]string
	err    error
}

func (f *fakeGeoLists) Loaded() bool     { return f.loaded }
func (f *fakeGeoLists) Built() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
func (f *fakeGeoLists) Lookup(string) geoip.Info {
	return geoip.Info{Country: "ID", CountryName: "Indonesia"}
}
func (f *fakeGeoLists) Prefixes(countries []string, asns []uint, limit int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range countries {
		for _, s := range f.byCode[c] {
			out = append(out, netip.MustParsePrefix(s))
		}
	}
	for range asns {
		out = append(out, netip.MustParsePrefix("9.9.9.0/24"))
	}
	if len(out) > limit {
		return nil, geoip.ErrTooManyPrefixes
	}
	return out, f.err
}

type memSettings map[string]string

func (m memSettings) GetSetting(k string) (string, error) {
	if v, ok := m[k]; ok {
		return v, nil
	}
	return "", store.ErrNotFound
}
func (m memSettings) SetSetting(k, v string) error { m[k] = v; return nil }

type geoFixture struct {
	g        *GeoBlock
	cfg      *fakeConfigStore
	audit    *fakeAudit
	settings memSettings
	lists    *fakeGeoLists
}

func newGeoFixture(t *testing.T) *geoFixture {
	t.Helper()
	active, _ := haproxycfg.EnsureServerStatePersistence(layersCfg)
	cfg := &fakeConfigStore{active: active, validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	f := &geoFixture{
		cfg: cfg, audit: &fakeAudit{}, settings: memSettings{},
		lists: &fakeGeoLists{loaded: true, byCode: map[string][]string{"ID": {"1.0.0.0/24", "2001:db9::/32"}, "SG": {"198.51.100.0/24"}}},
	}
	dir := t.TempDir()
	f.g = &GeoBlock{
		Service:  &PoolService{Config: cfg, Audit: f.audit},
		Settings: f.settings, Lists: f.lists,
		ListPath: filepath.Join(dir, "geo_block.lst"), AllowPath: filepath.Join(dir, "allow.lst"),
	}
	return f
}

func (f *geoFixture) save(form url.Values, edit ...func(*http.Request)) string {
	r := httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "203.0.113.5:1000"
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	f.g.Save(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == "policy_notice" {
			s, _ := url.QueryUnescape(c.Value)
			return s
		}
	}
	return ""
}

func (f *geoFixture) list() string {
	b, _ := os.ReadFile(f.g.ListPath)
	return string(b)
}

func geoForm(mode, country, asns string) url.Values {
	v := url.Values{"mode": {mode}, "asns": {asns}, "return": {"/security/geo"}}
	if country != "" {
		v["country"] = []string{country}
	}
	return v
}

func TestGeoSaveDenyThenOff(t *testing.T) {
	f := newGeoFixture(t)
	notice := f.save(geoForm("deny", "ID", "AS64500\n64500"))
	if failed := strings.HasPrefix(notice, "Gagal"); failed {
		t.Fatal(notice)
	}
	if got := f.list(); got != "1.0.0.0/24\n2001:db9::/32\n9.9.9.0/24\n" {
		t.Errorf("list = %q", got)
	}
	if len(f.cfg.savedDrafts) != 1 || haproxycfg.GeoMode(f.cfg.savedDrafts[0]) != "deny" {
		t.Fatalf("drafts = %v", f.cfg.savedDrafts)
	}
	if s := f.g.setting(); s.Mode != "deny" || s.Ranges != 3 || len(s.ASNs) != 1 || s.Countries[0] != "ID" {
		t.Errorf("setting = %+v", s)
	}
	detail := f.audit.entries[len(f.audit.entries)-1].Detail
	for _, want := range []string{"mode=deny", "ID", "64500", "3"} {
		if !strings.Contains(detail, want) {
			t.Errorf("audit %q misses %q", detail, want)
		}
	}
	f.cfg.active = f.cfg.savedDrafts[0]
	f.save(geoForm("off", "ID", ""))
	if len(f.cfg.savedDrafts) != 2 || haproxycfg.GeoMode(f.cfg.savedDrafts[1]) != "off" {
		t.Errorf("off did not remove the block: %v", f.cfg.savedDrafts)
	}
}

func TestGeoSaveRefusals(t *testing.T) {
	cases := map[string]struct {
		form  url.Values
		setup func(*geoFixture)
		edit  func(*http.Request)
		want  string
	}{
		"unknown mode":    {form: geoForm("maybe", "ID", "")},
		"unknown country": {form: geoForm("log", "XX", "")},
		"bad ASN":         {form: geoForm("log", "ID", "abc")},
		"nothing chosen":  {form: geoForm("deny", "", "")},
		"zero ranges":     {form: geoForm("log", "AD", "")},
		"too many":        {form: geoForm("log", "ID", ""), setup: func(f *geoFixture) { f.lists.err = geoip.ErrTooManyPrefixes }, want: "1.000.000"},
		"no database":     {form: geoForm("log", "ID", ""), setup: func(f *geoFixture) { f.lists.loaded = false }, want: "KONSOLGW_GEOIP"},
		"database error":  {form: geoForm("log", "ID", ""), setup: func(f *geoFixture) { f.lists.err = errors.New("corrupt") }},
		"own IP":          {form: geoForm("deny", "SG", ""), edit: func(r *http.Request) { r.RemoteAddr = "198.51.100.7:9" }, want: "198.51.100.7"},
		"own IP forwarded": {form: geoForm("deny", "SG", ""), want: "198.51.100.8", edit: func(r *http.Request) {
			r.RemoteAddr = "127.0.0.1:9"
			r.Header.Add("X-Forwarded-For", "8.8.8.8") // sent by the client
			r.Header.Add("X-Forwarded-For", "198.51.100.8")
		}},
		"unknown own IP": {form: geoForm("deny", "ID", ""), edit: func(r *http.Request) { r.RemoteAddr = "127.0.0.1:9" }},
	}
	for name, c := range cases {
		f := newGeoFixture(t)
		os.WriteFile(f.g.ListPath, []byte("old\n"), 0o664)
		if c.setup != nil {
			c.setup(f)
		}
		edit := c.edit
		if edit == nil {
			edit = func(*http.Request) {}
		}
		notice := f.save(c.form, edit)
		if !strings.HasPrefix(notice, "Gagal") || !strings.Contains(notice, c.want) {
			t.Errorf("%s: notice %q", name, notice)
		}
		if len(f.cfg.savedDrafts) != 0 || f.list() != "old\n" || len(f.settings) != 0 {
			t.Errorf("%s: something changed", name)
		}
	}
}

func TestGeoSaveOwnIPOnAllowlist(t *testing.T) {
	f := newGeoFixture(t)
	os.WriteFile(f.g.AllowPath, []byte("# office\n198.51.100.0/28\n"), 0o664)
	notice := f.save(geoForm("deny", "SG", ""), func(r *http.Request) { r.RemoteAddr = "198.51.100.7:9" })
	if strings.HasPrefix(notice, "Gagal") {
		t.Error(notice)
	}
}

func TestGeoSaveApplyFailureRestores(t *testing.T) {
	f := newGeoFixture(t)
	f.cfg.applyRes = cfgfile.ApplyResult{OK: false}
	os.WriteFile(f.g.ListPath, []byte("old\n"), 0o664)
	f.settings[geoSettingKey] = `{"mode":"log","ranges":7}`
	if notice := f.save(geoForm("deny", "ID", "")); !strings.HasPrefix(notice, "Gagal") {
		t.Error(notice)
	}
	if f.list() != "old\n" || f.g.setting().Ranges != 7 {
		t.Errorf("not restored: %q %+v", f.list(), f.g.setting())
	}
}

func TestISOCountries(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range isoCountries {
		if len(c.Code) != 2 || c.Name == "" || seen[c.Code] {
			t.Errorf("bad entry %+v", c)
		}
		seen[c.Code] = true
	}
	if len(seen) != 249 {
		t.Errorf("%d countries, want 249", len(seen))
	}
}

func TestRebuildAppliesOnlyWhenChanged(t *testing.T) {
	f := newGeoFixture(t)
	f.save(geoForm("log", "ID", ""))
	f.cfg.active = f.cfg.savedDrafts[0]
	if err := f.g.Rebuild(); err != nil || len(f.cfg.savedDrafts) != 1 {
		t.Fatalf("same database applied again: %v, %d drafts", err, len(f.cfg.savedDrafts))
	}
	f.lists.byCode["ID"] = []string{"1.0.1.0/24"}
	if err := f.g.Rebuild(); err != nil {
		t.Fatal(err)
	}
	if f.list() != "1.0.1.0/24\n" || len(f.cfg.savedDrafts) != 2 || f.g.setting().Ranges != 1 {
		t.Errorf("list %q, drafts %d, setting %+v", f.list(), len(f.cfg.savedDrafts), f.g.setting())
	}
	if u := f.audit.entries[len(f.audit.entries)-1].UserEmail; u != "system" {
		t.Errorf("audit user %q", u)
	}
}

func TestRebuildKeepsFileOnError(t *testing.T) {
	f := newGeoFixture(t)
	f.save(geoForm("deny", "ID", ""))
	f.cfg.active = f.cfg.savedDrafts[0]
	before := f.list()
	for name, broke := range map[string]func(){
		"unreadable": func() { f.lists.err = errors.New("corrupt") },
		"empty":      func() { f.lists.err, f.lists.byCode["ID"] = nil, nil },
	} {
		broke()
		if err := f.g.Rebuild(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if f.list() != before || len(f.cfg.savedDrafts) != 1 || f.g.setting().Error == "" {
			t.Errorf("%s: list %q, setting %+v", name, f.list(), f.g.setting())
		}
	}
	f.lists.err, f.lists.byCode["ID"] = nil, []string{"1.0.0.0/24", "2001:db9::/32"}
	if err := f.g.Rebuild(); err != nil || f.g.setting().Error != "" {
		t.Errorf("error not cleared: %v %+v", err, f.g.setting())
	}
}

func TestRebuildDoesNothingWhenOff(t *testing.T) {
	f := newGeoFixture(t)
	if err := f.g.Rebuild(); err != nil || len(f.cfg.savedDrafts) != 0 || f.list() != "" {
		t.Errorf("off: %v", err)
	}
}

func TestGeoSaveAuditFailureAfterApplyKeepsList(t *testing.T) {
	f := newGeoFixture(t)
	f.audit.failErr = errors.New("database is locked")
	notice := f.save(geoForm("deny", "ID", ""))
	if !strings.HasPrefix(notice, "Gagal") {
		t.Error(notice)
	}
	// HAProxy already runs the new rule, so the list and setting stay.
	if !strings.Contains(f.list(), "1.0.0.0/24") || f.g.setting().Mode != "deny" || len(f.cfg.savedDrafts) != 1 {
		t.Errorf("list %q, setting %+v, drafts %d", f.list(), f.g.setting(), len(f.cfg.savedDrafts))
	}
}

func TestGeoSaveApplyFailureReloadsOldList(t *testing.T) {
	f := newGeoFixture(t)
	f.cfg.applyRes = cfgfile.ApplyResult{OK: false}
	f.save(geoForm("deny", "ID", ""))
	if len(f.cfg.savedDrafts) != 2 || f.cfg.savedDrafts[1] != f.cfg.active {
		t.Errorf("old config not applied again after restoring the list: %d drafts", len(f.cfg.savedDrafts))
	}
}

func TestRebuildFollowsModeInConfig(t *testing.T) {
	f := newGeoFixture(t)
	f.save(geoForm("deny", "ID", ""))
	// A log mode backup was restored from the config page.
	restored, err := haproxycfg.SetGeoBlock(f.cfg.savedDrafts[0], []string{"http_in"}, "log")
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.active = restored
	v := f.g.View(httptest.NewRequest("GET", "/", nil), Chrome{}, "")
	if v.Mode != "log" || v.Setting.Mode != "deny" {
		t.Fatalf("view %q %q", v.Mode, v.Setting.Mode)
	}
	f.lists.byCode["ID"] = []string{"1.0.1.0/24"}
	if err := f.g.Rebuild(); err != nil {
		t.Fatal(err)
	}
	if got := haproxycfg.GeoMode(f.cfg.savedDrafts[len(f.cfg.savedDrafts)-1]); got != "log" || f.g.setting().Mode != "log" {
		t.Errorf("rebuild switched to %q, setting %q", got, f.g.setting().Mode)
	}
}

func TestGeoFailedSaveKeepsChoiceInForm(t *testing.T) {
	f := newGeoFixture(t)
	f.lists.err = geoip.ErrTooManyPrefixes
	form := geoForm("log", "SG", "AS64500")
	r := httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.g.Save(w, r)
	next := httptest.NewRequest(http.MethodGet, "/security/geo", nil)
	for _, c := range w.Result().Cookies() {
		next.AddCookie(c)
	}
	page := httptest.NewRecorder()
	v := f.g.View(next, Chrome{}, takeFlash(page, next))
	chosen := []string{}
	for _, c := range v.Countries {
		if c.Chosen {
			chosen = append(chosen, c.Code)
		}
	}
	if v.Form.Mode != "log" || v.ASNs != "AS64500" || len(chosen) != 1 || chosen[0] != "SG" {
		t.Errorf("form lost: mode %q asns %q countries %v", v.Form.Mode, v.ASNs, chosen)
	}
	if v.Setting.Mode != "off" {
		t.Errorf("a failed choice must not count as saved: %+v", v.Setting)
	}
}
