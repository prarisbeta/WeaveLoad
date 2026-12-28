package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"haproxy-gui/internal/haproxycfg"
)

const twoFronts = layersCfg + "\nfrontend https_in\n    bind :443\n    default_backend web\n"

func TestBotsNamesFrontendsWithoutTheRule(t *testing.T) {
	p, cfg := newBotPage(t)
	cfg.active, _ = haproxycfg.EnsureServerStatePersistence(twoFronts)
	if notice := saveBots(p, url.Values{"bot:GPTBot": {"deny"}}); strings.HasPrefix(notice, "Gagal") {
		t.Fatal(notice)
	}
	adopt(cfg)
	r := httptest.NewRequest(http.MethodGet, "/security/bots", nil)
	if v := p.View(r, Chrome{}, ""); len(v.Missing) != 0 {
		t.Fatalf("missing = %v", v.Missing)
	}
	// Removed by hand from https_in only.
	at := strings.Index(cfg.active, "frontend https_in")
	tail, _ := haproxycfg.SetCrawlerBlock(cfg.active[at:], []string{"https_in"}, false, false)
	cfg.active = cfg.active[:at] + tail
	if v := p.View(r, Chrome{}, ""); !slices.Equal(v.Missing, []string{"https_in"}) {
		t.Errorf("missing = %v", v.Missing)
	}
}

func TestBotsWarnsAboutTrapsAndShortCapture(t *testing.T) {
	p, cfg := newBotPage(t)
	r := httptest.NewRequest(http.MethodGet, "/security/bots", nil)
	if v := p.View(r, Chrome{}, ""); v.TrapLimits || v.ShortCapture {
		t.Errorf("plain config: %+v", v)
	}
	cfg.active = strings.Replace(cfg.active, "frontend http_in\n",
		"frontend http_in\n    capture request header User-Agent len 128\n    "+haproxycfg.TrapBegin+"\n    acl gui_ai_crawler hdr_sub(User-Agent) -i gptbot\n    "+haproxycfg.TrapEnd+"\n", 1)
	if v := p.View(r, Chrome{}, ""); !v.TrapLimits || !v.ShortCapture {
		t.Errorf("traps and short capture: traps=%v short=%v", v.TrapLimits, v.ShortCapture)
	}
}
