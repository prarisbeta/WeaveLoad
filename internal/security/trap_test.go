package security

import (
	"context"
	"testing"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security/crawler"
)

func trapLine(ip, path string) haproxylog.Line {
	l := line(ip, "GET", path, 404)
	return l
}

func TestEngine_TrapHitOnDotEnv(t *testing.T) {
	e := NewEngine(testThresholds())
	now := time.Now()
	got := e.Ingest([]haproxylog.Line{trapLine("198.51.100.7", "/.env")}, now)
	var trap *Detection
	for i := range got {
		if got[i].Rule == RuleTrapHit {
			trap = &got[i]
		}
	}
	if trap == nil {
		t.Fatalf("no trap_hit in %+v", got)
	}
	if trap.Severity != SeverityCritical || trap.Subject != "198.51.100.7" {
		t.Errorf("trap = %+v, want critical for the client", trap)
	}
}

func TestEngine_TrapHitPrefixAndCaseInsensitive(t *testing.T) {
	e := NewEngine(testThresholds())
	got := e.Ingest([]haproxylog.Line{trapLine("198.51.100.8", "/.GIT/config")}, time.Now())
	if !hasRule(got, RuleTrapHit) {
		t.Fatalf("/.GIT/config should be a trap hit, got %+v", got)
	}
}

func TestEngine_TrapHitNotForNormalPath(t *testing.T) {
	e := NewEngine(testThresholds())
	got := e.Ingest([]haproxylog.Line{
		trapLine("198.51.100.9", "/.github/workflows"),
		trapLine("198.51.100.9", "/products/env"),
	}, time.Now())
	if hasRule(got, RuleTrapHit) {
		t.Fatalf("normal paths must not trap, got %+v", got)
	}
}

func TestEngine_TrapHitIgnoresAllowlistedIP(t *testing.T) {
	thr := testThresholds()
	thr.AllowCIDRs = []string{"10.0.0.0/8"}
	e := NewEngine(thr)
	got := e.Ingest([]haproxylog.Line{trapLine("10.1.2.3", "/.env")}, time.Now())
	if hasRule(got, RuleTrapHit) {
		t.Fatalf("allowlisted client must not trap, got %+v", got)
	}
}

func hasRule(ds []Detection, r Rule) bool {
	for _, d := range ds {
		if d.Rule == r {
			return true
		}
	}
	return false
}

// fakeCrawlerResolver answers every PTR with a host outside the crawler's
// domains, so any claimed crawler is fake.
type fakeCrawlerResolver struct{}

func (fakeCrawlerResolver) LookupAddr(context.Context, string) ([]string, error) {
	return []string{"scanner.example.net."}, nil
}
func (fakeCrawlerResolver) LookupHost(context.Context, string) ([]string, error) { return nil, nil }

func crawlerLine(ip, ua string) haproxylog.Line {
	l := line(ip, "GET", "/products", 200)
	l.UserAgent = ua
	return l
}

func TestRunner_FakeCrawlerOnlyWhenFake(t *testing.T) {
	r := &Runner{Crawlers: &crawler.Verifier{Resolver: fakeCrawlerResolver{}}}
	now := time.Now()
	lines := []haproxylog.Line{
		crawlerLine("203.0.113.5", "Mozilla/5.0 (compatible; Applebot/0.1)"),
		crawlerLine("203.0.113.5", "Mozilla/5.0 (compatible; Applebot/0.1)"),
		crawlerLine("203.0.113.6", "Mozilla/5.0 (Windows NT 10.0) Chrome/120"),
	}
	got := r.checkCrawlers(lines, now)
	if len(got) != 1 {
		t.Fatalf("got %d detections, want exactly 1 for the fake Applebot: %+v", len(got), got)
	}
	if got[0].Rule != RuleFakeCrawler || got[0].Severity != SeverityHigh || got[0].Subject != "203.0.113.5" {
		t.Errorf("detection = %+v", got[0])
	}
}

func TestRunner_FakeCrawlerSilentWithoutVerifier(t *testing.T) {
	r := &Runner{}
	got := r.checkCrawlers([]haproxylog.Line{crawlerLine("203.0.113.5", "Applebot/0.1")}, time.Now())
	if len(got) != 0 {
		t.Fatalf("no verifier configured: got %+v", got)
	}
}
