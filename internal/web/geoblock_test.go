package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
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

const geoTestCfg = `defaults
    mode http

frontend http_in
    bind :80
    use_backend api if { path_beg /api }
    default_backend web

backend web
    balance roundrobin
    server a 10.0.0.2:80 check

backend api
    server b 10.0.0.3:80 check
`

func newGeoFixture(t *testing.T) *geoFixture {
	t.Helper()
	active, _ := haproxycfg.EnsureServerStatePersistence(geoTestCfg)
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

// post runs a handler and returns its notice. An applied draft becomes active.
func (f *geoFixture) post(h http.HandlerFunc, form url.Values, edit ...func(*http.Request)) string {
	r := httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "203.0.113.5:1000"
	for _, e := range edit {
		e(r)
	}
	w := httptest.NewRecorder()
	drafts := len(f.cfg.savedDrafts)
	h(w, r)
	if f.cfg.applyRes.OK && len(f.cfg.savedDrafts) > drafts {
		f.cfg.active = f.cfg.savedDrafts[len(f.cfg.savedDrafts)-1]
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "policy_notice" {
			s, _ := url.QueryUnescape(c.Value)
			return s
		}
	}
	return ""
}

func (f *geoFixture) save(form url.Values, edit ...func(*http.Request)) string {
	return f.post(f.g.Save, form, edit...)
}

func (f *geoFixture) must(t *testing.T, form url.Values) {
	t.Helper()
	if notice := f.save(form); strings.HasPrefix(notice, "Gagal") {
		t.Fatal(notice)
	}
}

func (f *geoFixture) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(f.g.ListPath), name))
	return string(b)
}

func (f *geoFixture) all(t *testing.T) GeoRules {
	t.Helper()
	all, err := f.g.rules()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// geoForm is a list rule for the given pools, or for all pools without any.
func geoForm(action, country string, pools ...string) url.Values {
	v := url.Values{"action": {action}, "match": {"list"}, "scope": {"all"}, "return": {"/security/geo"}}
	if country != "" {
		v["country"] = []string{country}
	}
	if len(pools) > 0 {
		v.Set("scope", "pools")
		v["pool"] = pools
	}
	return v
}

func with(v url.Values, key, value string) url.Values {
	v.Set(key, value)
	return v
}

func TestGeoDenyAndLogTogether(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID", "web"))
	f.must(t, geoForm("log", "SG"))
	if got := f.file("geo_1.lst"); got != "1.0.0.0/24\n2001:db9::/32\n" {
		t.Errorf("geo_1 = %q", got)
	}
	if got := f.file("geo_2.lst"); got != "198.51.100.0/24\n" {
		t.Errorf("geo_2 = %q", got)
	}
	want := map[int][]string{1: {"web"}, 2: {"http_in"}}
	if got := haproxycfg.GeoApplied(f.cfg.active); !reflect.DeepEqual(got, want) {
		t.Errorf("applied %v", got)
	}
	entry := f.audit.entries[len(f.audit.entries)-1]
	for _, part := range []string{"rule=2", "action=log", "SG", "pools=all", "ranges=1"} {
		if !strings.Contains(entry.Detail, part) {
			t.Errorf("audit %q misses %q", entry.Detail, part)
		}
	}
	if entry.Action != "geo.rule.add" {
		t.Errorf("action %q", entry.Action)
	}
}

func TestGeoEditRule(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID"))
	f.must(t, with(geoForm("log", "ID"), "id", "1"))
	if all := f.all(t); len(all.Rules) != 1 || all.Rules[0].Action != "log" || haproxycfg.GeoMode(f.cfg.active) != "log" {
		t.Errorf("%+v", all)
	}
}

func TestGeoEditMissingRule(t *testing.T) {
	f := newGeoFixture(t)
	notice := f.save(with(geoForm("log", "ID"), "id", "9"))
	if !strings.Contains(notice, "aturan tidak ditemukan") || len(f.cfg.savedDrafts) != 0 || len(f.settings) != 0 {
		t.Errorf("%q", notice)
	}
}

func TestGeoDelete(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID", "web"))
	f.must(t, geoForm("log", "SG"))
	f.lists.loaded = false
	if notice := f.post(f.g.Delete, url.Values{"id": {"1"}, "return": {"/security/geo"}}); notice != "Aturan dihapus." {
		t.Fatal(notice)
	}
	all := f.all(t)
	if len(all.Rules) != 1 || all.Rules[0].ID != 2 || f.file("geo_1.lst") == "" {
		t.Errorf("%+v", all)
	}
	if strings.Contains(f.cfg.active, "geo_1.lst") {
		t.Error("rule 1 still in the config")
	}
	f.lists.loaded = true
	f.must(t, geoForm("log", "ID"))
	if got := f.all(t).Rules[1].ID; got != 3 {
		t.Errorf("id %d used again", got)
	}
}

func TestGeoSaveRefusals(t *testing.T) {
	many := func(f *geoFixture, n, ranges int) {
		all := GeoRules{NextID: n + 1}
		for i := 1; i <= n; i++ {
			all.Rules = append(all.Rules, GeoRuleSetting{GeoRule: haproxycfg.GeoRule{ID: i, Action: "log", Match: "list"}, Ranges: ranges})
		}
		if err := f.g.keepRules(all); err != nil {
			panic(err)
		}
	}
	rest := with(geoForm("deny", ""), "match", "rest")
	cases := map[string]struct {
		form  url.Values
		setup func(*geoFixture)
		edit  func(*http.Request)
		want  string
	}{
		"deny rest":       {form: rest, want: "tidak boleh ditolak"},
		"unknown action":  {form: geoForm("maybe", "ID")},
		"unknown country": {form: geoForm("log", "XX")},
		"bad ASN":         {form: with(geoForm("log", "ID"), "asns", "abc")},
		"nothing chosen":  {form: geoForm("deny", "")},
		"unknown pool":    {form: geoForm("log", "ID", "gone"), want: "gone"},
		"no pool":         {form: with(geoForm("log", "ID"), "scope", "pools"), want: "minimal satu pool"},
		"21st rule":       {form: geoForm("log", "ID"), setup: func(f *geoFixture) { many(f, 20, 0) }, want: "20"},
		"total ranges":    {form: geoForm("log", "ID"), setup: func(f *geoFixture) { many(f, 2, 500000) }, want: "1.000.000"},
		"zero ranges":     {form: geoForm("log", "AD")},
		"no database":     {form: geoForm("log", "ID"), setup: func(f *geoFixture) { f.lists.loaded = false }, want: "KONSOLGW_GEOIP"},
		"database error":  {form: geoForm("log", "ID"), setup: func(f *geoFixture) { f.lists.err = errors.New("corrupt") }},
		"own IP":          {form: geoForm("deny", "SG", "web"), edit: func(r *http.Request) { r.RemoteAddr = "198.51.100.7:9" }, want: "198.51.100.7"},
		"own IP forwarded": {form: geoForm("deny", "SG"), want: "198.51.100.8", edit: func(r *http.Request) {
			r.RemoteAddr = "127.0.0.1:9"
			r.Header.Add("X-Forwarded-For", "8.8.8.8") // sent by the client
			r.Header.Add("X-Forwarded-For", "198.51.100.8")
		}},
		"unknown own IP": {form: geoForm("deny", "ID"), edit: func(r *http.Request) { r.RemoteAddr = "127.0.0.1:9" }},
	}
	for name, c := range cases {
		f := newGeoFixture(t)
		if c.setup != nil {
			c.setup(f)
		}
		before := f.settings[geoRulesKey]
		edit := c.edit
		if edit == nil {
			edit = func(*http.Request) {}
		}
		notice := f.save(c.form, edit)
		if !strings.HasPrefix(notice, "Gagal") || !strings.Contains(notice, c.want) {
			t.Errorf("%s: notice %q", name, notice)
		}
		if len(f.cfg.savedDrafts) != 0 || f.file("geo_1.lst") != "" || f.settings[geoRulesKey] != before {
			t.Errorf("%s: something changed", name)
		}
	}
}

func TestGeoSaveOwnIP(t *testing.T) {
	from := func(r *http.Request) { r.RemoteAddr = "198.51.100.7:9" }
	f := newGeoFixture(t)
	if notice := f.save(geoForm("log", "SG"), from); strings.HasPrefix(notice, "Gagal") {
		t.Error("log refused: ", notice)
	}
	os.WriteFile(f.g.AllowPath, []byte("# office\n198.51.100.0/28\n"), 0o664)
	if notice := f.save(geoForm("deny", "SG"), from); strings.HasPrefix(notice, "Gagal") {
		t.Error("allowlisted refused: ", notice)
	}
}

func TestGeoSaveApplyFailureRestores(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("log", "ID"))
	settings, active, drafts := f.settings[geoRulesKey], f.cfg.active, len(f.cfg.savedDrafts)
	f.cfg.applyRes = cfgfile.ApplyResult{OK: false}
	if notice := f.save(with(geoForm("log", "SG"), "id", "1")); !strings.HasPrefix(notice, "Gagal") {
		t.Error(notice)
	}
	if f.file("geo_1.lst") != "1.0.0.0/24\n2001:db9::/32\n" || f.settings[geoRulesKey] != settings {
		t.Errorf("not restored: %q", f.file("geo_1.lst"))
	}
	if len(f.cfg.savedDrafts) != drafts+2 || f.cfg.savedDrafts[drafts+1] != active {
		t.Errorf("old config not applied again: %d drafts", len(f.cfg.savedDrafts)-drafts)
	}
}

func TestGeoSaveAuditFailureAfterApplyKeepsList(t *testing.T) {
	f := newGeoFixture(t)
	f.audit.failErr = errors.New("database is locked")
	notice := f.save(geoForm("deny", "ID"))
	if !strings.HasPrefix(notice, "Gagal") {
		t.Error(notice)
	}
	// HAProxy already runs the new rule, so the list and setting stay.
	if f.file("geo_1.lst") == "" || len(f.all(t).Rules) != 1 || len(f.cfg.savedDrafts) != 1 {
		t.Errorf("list %q, drafts %d", f.file("geo_1.lst"), len(f.cfg.savedDrafts))
	}
}

func legacyGeo(t *testing.T) *geoFixture {
	t.Helper()
	f := newGeoFixture(t)
	f.settings[geoSettingKey] = `{"mode":"deny","countries":["ID"],"ranges":1}`
	os.WriteFile(f.g.ListPath, []byte("1.2.3.0/24\n"), 0o664)
	return f
}

func TestGeoFirstSaveMovesLegacyList(t *testing.T) {
	f := legacyGeo(t)
	f.must(t, geoForm("log", "SG"))
	all := f.all(t)
	if all.Legacy || len(all.Rules) != 2 || f.file("geo_1.lst") != "1.2.3.0/24\n" {
		t.Errorf("%+v, geo_1 %q", all, f.file("geo_1.lst"))
	}
	if !strings.Contains(f.cfg.active, "geo_1.lst") || strings.Contains(f.cfg.active, "geo_block.lst") {
		t.Error("config still names the old list")
	}
}

// The block an older version wrote has no rule number but is in force.
func TestGeoLegacyShowsApplied(t *testing.T) {
	f := legacyGeo(t)
	f.cfg.active = strings.Replace(geoTestCfg, "    bind :80\n", "    bind :80\n    "+haproxycfg.GeoBegin+"\n    http-request deny if { src -f x }\n    "+haproxycfg.GeoEnd+"\n", 1)
	v := f.g.View(httptest.NewRequest("GET", "/", nil), Chrome{}, "")
	if len(v.Rules) != 1 || len(v.Rules[0].AppliedIn) == 0 {
		t.Errorf("%+v", v.Rules)
	}
}

func TestRebuildAppliesOnlyWhenChanged(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("log", "ID"))
	if err := f.g.Rebuild(); err != nil || len(f.cfg.savedDrafts) != 1 {
		t.Fatalf("same database applied again: %v, %d drafts", err, len(f.cfg.savedDrafts))
	}
	f.lists.byCode["ID"] = []string{"1.0.1.0/24"}
	if err := f.g.Rebuild(); err != nil {
		t.Fatal(err)
	}
	if f.file("geo_1.lst") != "1.0.1.0/24\n" || len(f.cfg.savedDrafts) != 2 || f.all(t).Rules[0].Ranges != 1 {
		t.Errorf("list %q, drafts %d", f.file("geo_1.lst"), len(f.cfg.savedDrafts))
	}
	if u := f.audit.entries[len(f.audit.entries)-1].UserEmail; u != "system" {
		t.Errorf("audit user %q", u)
	}
}

func TestRebuildNeverChangesRules(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID"))
	// A backup where the rule only recorded was restored.
	restored, err := haproxycfg.SetGeoRules(f.cfg.active, []string{"http_in"},
		[]haproxycfg.GeoRule{{ID: 1, Action: "log", Match: "list", File: f.g.listFile(f.all(t), 1)}})
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.active = restored
	f.lists.byCode["ID"] = []string{"1.0.1.0/24"}
	if err := f.g.Rebuild(); err != nil {
		t.Fatal(err)
	}
	if got := f.cfg.savedDrafts[len(f.cfg.savedDrafts)-1]; got != restored || f.file("geo_1.lst") != "1.0.1.0/24\n" {
		t.Errorf("config changed or list not rebuilt:\n%s", got)
	}
}

func TestRebuildAllOrNothing(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("log", "ID"))
	f.must(t, geoForm("log", "SG"))
	drafts := len(f.cfg.savedDrafts)
	f.lists.byCode["ID"], f.lists.byCode["SG"] = []string{"1.0.1.0/24"}, nil
	if err := f.g.Rebuild(); err == nil {
		t.Fatal("no error")
	}
	if f.file("geo_1.lst") != "1.0.0.0/24\n2001:db9::/32\n" || len(f.cfg.savedDrafts) != drafts || !strings.Contains(f.all(t).Error, "#2") {
		t.Errorf("geo_1 %q, error %q", f.file("geo_1.lst"), f.all(t).Error)
	}
	f.lists.byCode["SG"] = []string{"198.51.100.0/24"}
	if err := f.g.Rebuild(); err != nil || f.all(t).Error != "" {
		t.Errorf("error not cleared: %v", err)
	}
}

func TestRebuildDoesNothingWithoutRules(t *testing.T) {
	f := newGeoFixture(t)
	if err := f.g.Rebuild(); err != nil || len(f.cfg.savedDrafts) != 0 || len(f.settings) != 0 {
		t.Errorf("%v", err)
	}
}

func TestRulesUnreadableTouchesNothing(t *testing.T) {
	f := newGeoFixture(t)
	f.settings[geoRulesKey] = "{"
	f.save(geoForm("log", "ID"))
	f.post(f.g.Delete, url.Values{"id": {"1"}})
	if err := f.g.Rebuild(); err == nil {
		t.Error("rebuild did not report it")
	}
	if len(f.cfg.savedDrafts) != 0 || f.settings[geoRulesKey] != "{" {
		t.Error("something changed")
	}
	if v := f.g.View(httptest.NewRequest("GET", "/", nil), Chrome{}, ""); v.LoadError == "" || v.CanSave {
		t.Errorf("view %+v", v)
	}
}

func TestGeoFailedSaveKeepsChoiceInForm(t *testing.T) {
	f := newGeoFixture(t)
	f.lists.err = geoip.ErrTooManyPrefixes
	form := with(geoForm("log", "SG", "web"), "asns", "AS64500")
	r := httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.g.Save(w, r)
	next := httptest.NewRequest(http.MethodGet, "/security/geo", nil)
	for _, c := range w.Result().Cookies() {
		next.AddCookie(c)
	}
	v := f.g.View(next, Chrome{}, takeFlash(httptest.NewRecorder(), next))
	chosen := []string{}
	for _, c := range v.Form.Countries {
		if c.Chosen {
			chosen = append(chosen, c.Code)
		}
	}
	if v.Form.Action != "log" || v.Form.Scope != "pools" || v.Form.ASNs != "AS64500" || len(chosen) != 1 || chosen[0] != "SG" {
		t.Errorf("form lost: %+v %v", v.Form.ASNs, chosen)
	}
	if len(v.Rules) != 0 {
		t.Errorf("a failed choice must not count as saved: %+v", v.Rules)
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

func (f *geoFixture) view() *geoView {
	return f.g.View(httptest.NewRequest("GET", "/", nil), Chrome{}, "")
}

// A restored or hand edited config is reported, and Sync writes the rules back.
func TestGeoDriftAndSync(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID", "web"))
	if f.view().Drift {
		t.Fatal("drift right after a save")
	}
	applied := f.cfg.active
	f.post(f.g.Delete, url.Values{"id": {"1"}})
	f.cfg.active = applied // an earlier backup was restored
	if !f.view().Drift {
		t.Fatal("restored rule not reported")
	}
	if notice := f.post(f.g.Sync, url.Values{}); strings.HasPrefix(notice, "Gagal") {
		t.Fatal(notice)
	}
	if strings.Contains(f.cfg.active, haproxycfg.GeoBegin) || f.view().Drift {
		t.Error("not synced")
	}
}

func TestGeoSyncRefusesOwnIP(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "SG"))
	drafts := len(f.cfg.savedDrafts)
	f.cfg.active = geoTestCfg
	notice := f.post(f.g.Sync, url.Values{}, func(r *http.Request) { r.RemoteAddr = "198.51.100.7:9" })
	if !strings.Contains(notice, "198.51.100.7") || len(f.cfg.savedDrafts) != drafts {
		t.Errorf("%q", notice)
	}
}

// A renamed pool keeps its block: the row must say it is still in force.
func TestGeoRenamedPoolStillApplied(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID", "web"))
	f.cfg.active = strings.Replace(f.cfg.active, "\nbackend web\n", "\nbackend web2\n", 1)
	v := f.view()
	if v.Rules[0].Inactive || len(v.Rules[0].AppliedIn) != 1 || v.Rules[0].AppliedIn[0] != "web2" || !v.Drift {
		t.Errorf("%+v drift=%v", v.Rules[0], v.Drift)
	}
}

func TestGeoViewReportsUnreadableConfig(t *testing.T) {
	f := newGeoFixture(t)
	f.must(t, geoForm("deny", "ID", "web"))
	f.cfg.activeErr = errors.New("permission denied")
	v := f.view()
	if !strings.Contains(v.LoadError, "permission denied") || len(v.Rules) != 0 || v.CanSave {
		t.Errorf("%+v", v)
	}
}
