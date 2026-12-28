// Package crawler knows the AI crawlers that announce themselves in the
// User-Agent and checks, by the method each operator publishes, whether a
// request claiming to be one really comes from it. Anyone can write
// "GPTBot" in a header; the address is what proves it.
package crawler

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Crawler is one known AI crawler or search engine.
type Crawler struct {
	Name    string // the name shown to operators and used as the range file name
	UAToken string // matched case-insensitively inside the User-Agent
	// VerifyDomains are the DNS suffixes the crawler's reverse record must end
	// in (reverse lookup, then forward lookup back to the same address).
	VerifyDomains []string
	Search        bool // a search engine, which the AI crawler traps leave alone
}

// known lists the crawlers. A crawler with no VerifyDomains is checked only
// against the operator's range file (<RangeDir>/<name>.txt, lower case), and
// with neither it can never be called fake: we cannot prove it either way.
var known = []Crawler{
	{Name: "GPTBot", UAToken: "gptbot"},
	{Name: "ChatGPT-User", UAToken: "chatgpt-user"},
	{Name: "OAI-SearchBot", UAToken: "oai-searchbot"},
	{Name: "ClaudeBot", UAToken: "claudebot"},
	{Name: "Claude-User", UAToken: "claude-user"},
	{Name: "Claude-SearchBot", UAToken: "claude-searchbot"},
	{Name: "anthropic-ai", UAToken: "anthropic-ai"},
	{Name: "PerplexityBot", UAToken: "perplexitybot"},
	{Name: "Perplexity-User", UAToken: "perplexity-user"},
	{Name: "CCBot", UAToken: "ccbot"},
	{Name: "Bytespider", UAToken: "bytespider"},
	{Name: "Meta-ExternalAgent", UAToken: "meta-externalagent"},
	{Name: "Amazonbot", UAToken: "amazonbot", VerifyDomains: []string{".crawl.amazonbot.amazon", ".amazonbot.amazon"}},
	{Name: "Applebot", UAToken: "applebot", VerifyDomains: []string{".applebot.apple.com"}},
	{Name: "Googlebot", UAToken: "googlebot", VerifyDomains: []string{".googlebot.com", ".google.com"}, Search: true},
	{Name: "Bingbot", UAToken: "bingbot", VerifyDomains: []string{".search.msn.com"}, Search: true},
}

// Known returns a copy of the crawler list.
func Known() []Crawler { return append([]Crawler(nil), known...) }

// ByUA returns the crawler a User-Agent claims to be.
func ByUA(ua string) (Crawler, bool) {
	lower := strings.ToLower(ua)
	for _, c := range known {
		if strings.Contains(lower, c.UAToken) {
			return c, true
		}
	}
	return Crawler{}, false
}

// Verdict is what the checks concluded about one address.
type Verdict int

const (
	// Unknown means the address could not be judged: no verification method,
	// a DNS error, or the lookup budget was spent. Never treated as fake.
	Unknown Verdict = iota
	Verified
	Fake
)

func (v Verdict) String() string {
	switch v {
	case Verified:
		return "verified"
	case Fake:
		return "fake"
	}
	return "unknown"
}

// Resolver is the slice of net.Resolver the checks use.
type Resolver interface {
	LookupAddr(ctx context.Context, ip string) ([]string, error)
	LookupHost(ctx context.Context, name string) ([]string, error)
}

const (
	cacheTTL         = 24 * time.Hour
	lookupTimeout    = 1500 * time.Millisecond
	defaultPerMinute = 30
)

// Verifier checks addresses. The zero value needs only a Resolver (or none,
// when only range files are used). It is safe for concurrent use.
type Verifier struct {
	Resolver Resolver
	// RangeDir holds <name>.txt files, one IP or CIDR per line, "#" comments.
	RangeDir string
	// MaxPerMinute caps DNS checks; default 30. Over the cap, Check says Unknown.
	MaxPerMinute int
	Now          func() time.Time

	mu     sync.Mutex
	cache  map[string]cached
	window time.Time
	used   int
}

type cached struct {
	v   Verdict
	exp time.Time
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Check judges whether ip is really crawler c.
func (v *Verifier) Check(c Crawler, ip string) Verdict {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return Unknown
	}
	addr = addr.Unmap()
	ranges, haveRanges := v.loadRanges(c)
	if len(c.VerifyDomains) == 0 && !haveRanges {
		return Unknown
	}
	inRange := false
	for _, p := range ranges {
		if p.Contains(addr) {
			inRange = true
			break
		}
	}
	if inRange {
		return Verified
	}
	if len(c.VerifyDomains) == 0 {
		return Fake // the operator's own range list is authoritative
	}

	key := c.Name + "|" + addr.String()
	now := v.now()
	v.mu.Lock()
	if e, ok := v.cache[key]; ok && now.Before(e.exp) {
		v.mu.Unlock()
		return e.v
	}
	if !v.allowLookup(now) || v.Resolver == nil {
		v.mu.Unlock()
		return Unknown
	}
	v.mu.Unlock()

	verdict := v.checkDNS(c, addr)
	if verdict != Unknown {
		v.mu.Lock()
		if v.cache == nil {
			v.cache = map[string]cached{}
		}
		v.cache[key] = cached{verdict, now.Add(cacheTTL)}
		v.mu.Unlock()
	}
	return verdict
}

// allowLookup spends one unit of the per-minute budget. Caller holds v.mu.
func (v *Verifier) allowLookup(now time.Time) bool {
	limit := v.MaxPerMinute
	if limit <= 0 {
		limit = defaultPerMinute
	}
	if now.Sub(v.window) >= time.Minute {
		v.window, v.used = now, 0
	}
	if v.used >= limit {
		return false
	}
	v.used++
	return true
}

func (v *Verifier) checkDNS(c Crawler, addr netip.Addr) Verdict {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	names, err := v.Resolver.LookupAddr(ctx, addr.String())
	if err != nil {
		return Unknown
	}
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if !hasSuffixAny(n, c.VerifyDomains) {
			continue
		}
		addrs, err := v.Resolver.LookupHost(ctx, n)
		if err != nil {
			return Unknown
		}
		for _, a := range addrs {
			if got, err := netip.ParseAddr(a); err == nil && got.Unmap() == addr {
				return Verified
			}
		}
	}
	return Fake
}

func hasSuffixAny(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// loadRanges reads the crawler's range file. The second result is false when
// there is no usable file.
func (v *Verifier) loadRanges(c Crawler) ([]netip.Prefix, bool) {
	if v.RangeDir == "" {
		return nil, false
	}
	f, err := os.Open(filepath.Join(v.RangeDir, strings.ToLower(c.Name)+".txt"))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var out []netip.Prefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(line); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, len(out) > 0
}

// SystemResolver is the Resolver backed by the operating system's DNS.
type SystemResolver struct{}

func (SystemResolver) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}
func (SystemResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, name)
}
