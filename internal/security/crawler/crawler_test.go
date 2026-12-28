package crawler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeResolver struct {
	ptr   map[string][]string
	host  map[string][]string
	err   error
	calls int
}

func (f *fakeResolver) LookupAddr(_ context.Context, ip string) ([]string, error) {
	f.calls++
	return f.ptr[ip], f.err
}
func (f *fakeResolver) LookupHost(_ context.Context, name string) ([]string, error) {
	f.calls++
	return f.host[name], f.err
}

var t0 = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func apple() Crawler {
	c, _ := ByUA("Mozilla/5.0 (Macintosh) Applebot/0.1")
	return c
}

func TestByUA_MatchesTokenCaseInsensitively(t *testing.T) {
	c, ok := ByUA("Mozilla/5.0 AppleWebKit/537.36; compatible; gptbot/1.2; +https://openai.com/gptbot")
	if !ok || c.Name != "GPTBot" {
		t.Fatalf("ByUA = %+v ok=%v", c, ok)
	}
	if _, ok := ByUA("Mozilla/5.0 (Windows NT 10.0) Chrome/120"); ok {
		t.Error("a normal browser is not an AI crawler")
	}
}

func TestVerifier_ReverseThenForwardConfirms(t *testing.T) {
	r := &fakeResolver{
		ptr:  map[string][]string{"17.58.1.1": {"17-58-1-1.applebot.apple.com."}},
		host: map[string][]string{"17-58-1-1.applebot.apple.com": {"17.58.1.1"}},
	}
	v := &Verifier{Resolver: r, Now: func() time.Time { return t0 }}
	if got := v.Check(apple(), "17.58.1.1"); got != Verified {
		t.Errorf("Check = %v, want Verified", got)
	}
}

func TestVerifier_MismatchIsFake(t *testing.T) {
	r := &fakeResolver{
		ptr:  map[string][]string{"203.0.113.9": {"evil.example.net."}},
		host: map[string][]string{"evil.example.net": {"203.0.113.9"}},
	}
	v := &Verifier{Resolver: r, Now: func() time.Time { return t0 }}
	if got := v.Check(apple(), "203.0.113.9"); got != Fake {
		t.Errorf("Check = %v, want Fake", got)
	}
}

// A PTR under the right domain whose forward lookup points elsewhere is a
// spoofed reverse record, not a verified crawler.
func TestVerifier_ForwardMismatchIsFake(t *testing.T) {
	r := &fakeResolver{
		ptr:  map[string][]string{"203.0.113.9": {"x.applebot.apple.com."}},
		host: map[string][]string{"x.applebot.apple.com": {"17.58.1.1"}},
	}
	v := &Verifier{Resolver: r, Now: func() time.Time { return t0 }}
	if got := v.Check(apple(), "203.0.113.9"); got != Fake {
		t.Errorf("Check = %v, want Fake", got)
	}
}

func TestVerifier_DNSErrorIsUnknown(t *testing.T) {
	v := &Verifier{Resolver: &fakeResolver{err: errors.New("timeout")}, Now: func() time.Time { return t0 }}
	if got := v.Check(apple(), "203.0.113.9"); got != Unknown {
		t.Errorf("Check = %v, want Unknown", got)
	}
}

func TestVerifier_CrawlerWithoutMethodIsNeverFake(t *testing.T) {
	c, ok := ByUA("Mozilla/5.0 (compatible; ClaudeBot/1.0)")
	if !ok {
		t.Fatal("ClaudeBot not known")
	}
	r := &fakeResolver{}
	v := &Verifier{Resolver: r, Now: func() time.Time { return t0 }}
	if got := v.Check(c, "203.0.113.9"); got != Unknown || r.calls != 0 {
		t.Errorf("Check = %v calls=%d, want Unknown with no lookups", got, r.calls)
	}
}

func TestVerifier_RangeFileVerifiesAndRejects(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gptbot.txt"), []byte("# OpenAI\n20.171.206.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, _ := ByUA("GPTBot/1.2")
	v := &Verifier{RangeDir: dir, Resolver: &fakeResolver{}, Now: func() time.Time { return t0 }}
	if got := v.Check(c, "20.171.206.77"); got != Verified {
		t.Errorf("inside range = %v", got)
	}
	if got := v.Check(c, "203.0.113.9"); got != Fake {
		t.Errorf("outside range = %v, want Fake", got)
	}
}

func TestVerifier_MissingRangeFileIsUnknown(t *testing.T) {
	c, _ := ByUA("GPTBot/1.2")
	v := &Verifier{RangeDir: t.TempDir(), Resolver: &fakeResolver{}, Now: func() time.Time { return t0 }}
	if got := v.Check(c, "203.0.113.9"); got != Unknown {
		t.Errorf("Check = %v, want Unknown", got)
	}
}

func TestVerifier_CachesResult(t *testing.T) {
	r := &fakeResolver{ptr: map[string][]string{"203.0.113.9": {"evil.example.net."}}, host: map[string][]string{}}
	now := t0
	v := &Verifier{Resolver: r, Now: func() time.Time { return now }}
	v.Check(apple(), "203.0.113.9")
	first := r.calls
	v.Check(apple(), "203.0.113.9")
	if r.calls != first {
		t.Errorf("second check did lookups: %d -> %d", first, r.calls)
	}
	now = t0.Add(25 * time.Hour)
	v.Check(apple(), "203.0.113.9")
	if r.calls == first {
		t.Error("an expired cache entry must be looked up again")
	}
}

func TestVerifier_LookupsAreRateLimited(t *testing.T) {
	r := &fakeResolver{ptr: map[string][]string{}, host: map[string][]string{}}
	v := &Verifier{Resolver: r, MaxPerMinute: 3, Now: func() time.Time { return t0 }}
	for i := 0; i < 10; i++ {
		v.Check(apple(), "203.0.113."+string(rune('1'+i)))
	}
	if r.calls > 3*2 { // one PTR lookup (+ at most one forward) per allowed check
		t.Errorf("did %d lookups for a limit of 3 checks", r.calls)
	}
	if got := v.Check(apple(), "198.51.100.77"); got != Unknown {
		t.Errorf("over the limit = %v, want Unknown", got)
	}
}

func TestByUASearchEngines(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (compatible; Googlebot/2.1)": "Googlebot",
		"compatible; BingBot/2.0":                 "Bingbot",
	} {
		c, ok := ByUA(ua)
		if !ok || c.Name != want || !c.Search || len(c.VerifyDomains) == 0 {
			t.Errorf("ByUA(%q) = %+v, %v", ua, c, ok)
		}
	}
}
