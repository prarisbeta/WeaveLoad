package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

type botRollup struct {
	mapRollup
	bots []store.TopValue
}

func (b botRollup) Top(string, store.RollupQuery, int) ([]store.TopValue, error) {
	return b.bots, b.err
}

func newBotPage(t *testing.T) (*CrawlerPage, *fakeConfigStore) {
	t.Helper()
	active, _ := haproxycfg.EnsureServerStatePersistence(layersCfg)
	cfg := &fakeConfigStore{active: active, validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	dir := t.TempDir()
	return &CrawlerPage{
		Service: &PoolService{Config: cfg, Audit: &fakeAudit{}}, Rollup: botRollup{},
		DenyPath: filepath.Join(dir, "bot_deny.lst"), LogPath: filepath.Join(dir, "bot_log.lst"),
	}, cfg
}

func saveBots(p *CrawlerPage, form url.Values) string {
	form.Set("return", "/security/bots")
	r := httptest.NewRequest(http.MethodPost, "/api/bots", strings.NewReader(form.Encode()))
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

// adopt makes the applied draft the active config, as the real store does.
func adopt(cfg *fakeConfigStore) {
	if n := len(cfg.savedDrafts); n > 0 {
		cfg.active = cfg.savedDrafts[n-1]
	}
}

func read(path string) string { b, _ := os.ReadFile(path); return string(b) }

func action(v *botsView, name string) string {
	for _, row := range v.Rows {
		if row.Name == name {
			return row.Action
		}
	}
	return "?"
}

func TestBotsSaveAndShow(t *testing.T) {
	p, cfg := newBotPage(t)
	r := httptest.NewRequest(http.MethodGet, "/security/bots", nil)
	notice := saveBots(p, url.Values{"bot:GPTBot": {"deny"}, "bot:CCBot": {"log"}, "bot:ClaudeBot": {"allow"}})
	if strings.HasPrefix(notice, "Gagal") {
		t.Fatal(notice)
	}
	adopt(cfg)
	if read(p.DenyPath) != "gptbot\n" || read(p.LogPath) != "ccbot\n" {
		t.Errorf("lists = %q %q", read(p.DenyPath), read(p.LogPath))
	}
	if deny, watch := haproxycfg.CrawlerRules(cfg.active); !deny || !watch {
		t.Errorf("block deny=%v watch=%v", deny, watch)
	}
	v := p.View(r, Chrome{}, "")
	if action(v, "GPTBot") != "deny" || action(v, "CCBot") != "log" || action(v, "ClaudeBot") != "allow" || v.Drift {
		t.Errorf("view %+v", v)
	}

	// A config without the block must not claim the bot is refused.
	cfg.active, _ = haproxycfg.SetCrawlerBlock(cfg.active, []string{"http_in"}, false, false)
	if v := p.View(r, Chrome{}, ""); action(v, "GPTBot") != "allow" || !v.Drift {
		t.Errorf("after the block is gone: %q drift=%v", action(v, "GPTBot"), v.Drift)
	}

	cfg.active = cfg.savedDrafts[0]
	saveBots(p, url.Values{"bot:GPTBot": {"allow"}})
	adopt(cfg)
	if deny, watch := haproxycfg.CrawlerRules(cfg.active); deny || watch || read(p.DenyPath) != "" {
		t.Errorf("all allow left deny=%v watch=%v list=%q", deny, watch, read(p.DenyPath))
	}
}

func TestBotsRefusesBadInput(t *testing.T) {
	p, cfg := newBotPage(t)
	before := cfg.active
	for _, form := range []url.Values{
		{"bot:Nobody": {"deny"}},
		{"bot:GPTBot": {"nuke"}},
		{"bot:Googlebot": {"deny"}},
	} {
		if notice := saveBots(p, form); !strings.HasPrefix(notice, "Gagal") {
			t.Errorf("%v accepted: %q", form, notice)
		}
	}
	if cfg.active != before || read(p.DenyPath) != "" {
		t.Error("a refused form changed something")
	}
	if notice := saveBots(p, url.Values{"bot:Googlebot": {"deny"}, "confirm_search": {"1"}}); strings.HasPrefix(notice, "Gagal") {
		t.Errorf("confirmed: %q", notice)
	}
}

func TestBotsApplyFailureRestoresLists(t *testing.T) {
	p, cfg := newBotPage(t)
	saveBots(p, url.Values{"bot:GPTBot": {"deny"}})
	adopt(cfg)
	cfg.applyRes = cfgfile.ApplyResult{OK: false, Output: "reload failed"}
	if notice := saveBots(p, url.Values{"bot:CCBot": {"deny"}}); !strings.HasPrefix(notice, "Gagal") {
		t.Errorf("notice = %q", notice)
	}
	if read(p.DenyPath) != "gptbot\n" {
		t.Errorf("list not restored: %q", read(p.DenyPath))
	}
}

func TestBotsCounts(t *testing.T) {
	p, cfg := newBotPage(t)
	p.Rollup = botRollup{bots: []store.TopValue{{Value: "GPTBot", N: 4}}}
	r := httptest.NewRequest(http.MethodGet, "/security/bots", nil)
	v := p.View(r, Chrome{}, "")
	if !v.NoCapture {
		t.Error("no capture line, yet counts are offered")
	}
	cfg.active = strings.Replace(cfg.active, "frontend http_in\n", "frontend http_in\n    capture request header User-Agent len 128\n", 1)
	v = p.View(r, Chrome{}, "")
	if v.NoCapture || v.Failed || v.Rows[0].Name != "GPTBot" || v.Rows[0].Day != 4 || v.Rows[0].Week != 4 {
		t.Errorf("view = %+v", v.Rows[0])
	}
	p.Rollup = botRollup{mapRollup: mapRollup{err: errors.New("x")}}
	if v := p.View(r, Chrome{}, ""); !v.Failed || len(v.Rows) == 0 {
		t.Error("a read error must keep the choices and say so")
	}
}
