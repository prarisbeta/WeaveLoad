package haproxycfg

import (
	"strings"
	"testing"
)

const trapSample = `global
    daemon

frontend fe_web
    bind :80
    mode http
    capture request header Host len 64
    default_backend be_app

backend be_app
    server app 127.0.0.1:8080
`

func TestTrapFiles_DefaultPolicyIsLimit(t *testing.T) {
	cfg := DefaultTrapConfig()
	if cfg.CrawlerPolicy != CrawlerLimit || cfg.CrawlerPerMin != 30 {
		t.Fatalf("default = %+v, want limit at 30 per minute", cfg)
	}
}

func TestTrapLines_LimitRulesAndTokens(t *testing.T) {
	lines, err := TrapLines(DefaultTrapConfig(), "    ")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"acl gui_trap path_beg -i /.env /.git/",
		`http-request return status 404`,
		"hdr_sub(User-Agent) -i gptbot",
		"sc1_http_req_rate(gui_crawl_tbl) gt 30",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestTrapLines_AllowAddsNoCrawlerRules(t *testing.T) {
	cfg := DefaultTrapConfig()
	cfg.CrawlerPolicy = CrawlerAllow
	lines, _ := TrapLines(cfg, "")
	if strings.Contains(strings.Join(lines, "\n"), "gui_ai_crawler") {
		t.Errorf("allow policy must not touch crawlers:\n%s", strings.Join(lines, "\n"))
	}
}

func TestTrapLines_RejectsBadInput(t *testing.T) {
	cases := []TrapConfig{
		{Paths: []string{"/.env x"}, CrawlerPolicy: CrawlerAllow},
		{Paths: []string{"env"}, CrawlerPolicy: CrawlerAllow},
		{Paths: []string{"/ok"}, CrawlerPolicy: "nope"},
		{Paths: []string{"/ok"}, CrawlerPolicy: CrawlerLimit, CrawlerPerMin: 0},
	}
	for _, c := range cases {
		if _, err := TrapLines(c, ""); err == nil {
			t.Errorf("TrapLines(%+v) accepted bad input", c)
		}
	}
}

func TestSetTraps_AddsAllowlistedRulesIdempotently(t *testing.T) {
	out, changed, err := SetTraps(trapSample, []string{"fe_web"}, true, DefaultTrapConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 1 {
		t.Fatalf("changed = %v", changed)
	}
	if !strings.Contains(out, TrapBegin) || !strings.Contains(out, "backend "+CrawlTable) {
		t.Fatalf("block or counter table missing:\n%s", out)
	}
	// the trap block sits right after the frontend line
	if !strings.Contains(out, "frontend fe_web\n    "+TrapBegin) {
		t.Errorf("trap block not right after frontend line:\n%s", out)
	}
	again, changed2, _ := SetTraps(out, []string{"fe_web"}, true, DefaultTrapConfig())
	if again != out || len(changed2) != 0 {
		t.Errorf("second enable changed the config")
	}
	if strings.Count(again, "backend "+CrawlTable) != 1 {
		t.Errorf("counter table duplicated")
	}
}

func TestSetTraps_OffRemovesBlockAndTable(t *testing.T) {
	on, _, _ := SetTraps(trapSample, []string{"fe_web"}, true, DefaultTrapConfig())
	off, changed, err := SetTraps(on, []string{"fe_web"}, false, DefaultTrapConfig())
	if err != nil || len(changed) != 1 {
		t.Fatalf("off: err=%v changed=%v", err, changed)
	}
	if strings.Contains(off, TrapBegin) || strings.Contains(off, CrawlTableBegin) {
		t.Errorf("fences left behind:\n%s", off)
	}
	if strings.TrimSpace(off) != strings.TrimSpace(trapSample) {
		t.Errorf("off did not restore the original:\n%s", off)
	}
}

func TestSetTraps_UnknownFrontendIsError(t *testing.T) {
	if _, _, err := SetTraps(trapSample, []string{"fe_missing"}, true, DefaultTrapConfig()); err == nil {
		t.Fatal("want error for missing frontend")
	}
}

func TestSyncCrawlTable_UpgradesOldTable(t *testing.T) {
	old := syncCrawlTable(trapSample, true)
	old = strings.Replace(old, "type ipv6 ", "type ip ", 1)
	got := syncCrawlTable(old, true)
	if !strings.Contains(got, "stick-table type ipv6 ") || strings.Count(got, CrawlTableBegin) != 1 {
		t.Fatalf("not upgraded:\n%s", got)
	}
}
