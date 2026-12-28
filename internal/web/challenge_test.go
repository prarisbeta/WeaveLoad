package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

type siteRollup struct {
	mapRollup
	counts []store.RollupCount
}

func (s siteRollup) Counts(store.RollupQuery) ([]store.RollupCount, error) { return s.counts, nil }

func newChallengePage(t *testing.T) (*ChallengePage, *fakeConfigStore) {
	t.Helper()
	active, _ := haproxycfg.EnsureServerStatePersistence(layersCfg)
	cfg := &fakeConfigStore{active: active, validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	os.WriteFile(at("hosts_http.map"), []byte("# hosts\nWWW.a.test web\nb.test web\n"), 0o600)
	os.WriteFile(at("hosts_https.map"), []byte("b.test web\nwww.a.test web\n"), 0o600)
	return &ChallengePage{
		Service: &PoolService{Config: cfg, Audit: &fakeAudit{}}, Rollup: siteRollup{},
		OnPath: at("on.lst"), LogPath: at("log.lst"), ExemptPath: at("exempt.lst"),
		HTTPMap: at("hosts_http.map"), HTTPSMap: at("hosts_https.map"),
	}, cfg
}

func saveChallenge(p *ChallengePage, form url.Values) string {
	form.Set("return", "/security/challenge")
	r := httptest.NewRequest(http.MethodPost, "/api/challenge", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	p.Save(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == "policy_notice" {
			s, _ := url.QueryUnescape(c.Value)
			return s
		}
	}
	return ""
}

func viewChallenge(p *ChallengePage) *challengePageView {
	return p.View(httptest.NewRequest(http.MethodGet, "/security/challenge", nil), Chrome{}, "")
}

func TestChallengeSaveWritesListsAndRule(t *testing.T) {
	p, cfg := newChallengePage(t)
	notice := saveChallenge(p, url.Values{"domain:www.a.test": {"check"}, "domain:b.test": {"log"}, "exempt": {"/api/\r\n\r\n /hook "}, "confirm_check": {"1"}})
	if strings.HasPrefix(notice, "Gagal") {
		t.Fatal(notice)
	}
	adopt(cfg)
	if got := read(p.OnPath) + "|" + read(p.LogPath) + "|" + read(p.ExemptPath); got != "www.a.test\n|b.test\n|/api/\n/hook\n" {
		t.Errorf("lists = %q", got)
	}
	if on, watch := haproxycfg.ChallengeRules(cfg.active); !on || !watch {
		t.Errorf("rules = %v %v", on, watch)
	}
	v := viewChallenge(p)
	want := []challengeRow{{Domain: "b.test", Mode: "log"}, {Domain: "www.a.test", Mode: "check"}}
	if !slices.Equal(v.Rows, want) || v.Exempt != "/api/\n/hook\n" || v.Drift || len(v.Missing) != 0 {
		t.Errorf("view = %+v", v)
	}
}

func TestChallengeRefuses(t *testing.T) {
	for name, form := range map[string]url.Values{
		"unknown domain":  {"domain:evil.test": {"log"}},
		"unknown mode":    {"domain:b.test": {"block"}},
		"relative path":   {"exempt": {"api/"}},
		"path with space": {"exempt": {"/a b"}},
		"no confirmation": {"domain:b.test": {"check"}},
	} {
		p, cfg := newChallengePage(t)
		if notice := saveChallenge(p, form); !strings.HasPrefix(notice, "Gagal") {
			t.Errorf("%s: notice = %q", name, notice)
		}
		if len(cfg.savedDrafts) != 0 {
			t.Errorf("%s: config applied", name)
		}
	}
}

func TestChallengeAllOffRemovesRule(t *testing.T) {
	p, cfg := newChallengePage(t)
	saveChallenge(p, url.Values{"domain:b.test": {"log"}})
	adopt(cfg)
	if notice := saveChallenge(p, url.Values{"domain:b.test": {"off"}}); strings.HasPrefix(notice, "Gagal") {
		t.Fatal(notice)
	}
	adopt(cfg)
	if strings.Contains(cfg.active, haproxycfg.ChallengeBegin) || read(p.LogPath) != "" {
		t.Errorf("not removed: list %q", read(p.LogPath))
	}
}

func TestChallengeViewCountsAndMissing(t *testing.T) {
	p, cfg := newChallengePage(t)
	cfg.active, _ = haproxycfg.EnsureServerStatePersistence(twoFronts)
	saveChallenge(p, url.Values{"domain:b.test": {"log"}})
	adopt(cfg)
	p.Rollup = siteRollup{counts: []store.RollupCount{
		{Site: "b.test", Layer: "challengelog", N: 4}, {Site: "b.test", Layer: "challenge", N: 2}, {Site: "b.test", Layer: "", N: 90},
	}}
	at := strings.Index(cfg.active, "frontend https_in")
	tail, _ := haproxycfg.SetChallengeBlock(cfg.active[at:], []string{"https_in"}, false, false, nil)
	cfg.active = cfg.active[:at] + tail
	v := viewChallenge(p)
	if v.Rows[0].Day != 6 || !slices.Equal(v.Missing, []string{"https_in"}) {
		t.Errorf("rows = %+v missing = %v", v.Rows, v.Missing)
	}
}
