package timemachine

import (
	"net/netip"
	"testing"
	"time"

	"haproxy-gui/internal/haproxylog"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func req(ip string, after time.Duration) Request {
	return Request{At: t0.Add(after).UnixMilli(), IP: netip.MustParseAddr(ip), Status: 200}
}

func count(v Verdicts) int {
	n := 0
	for _, r := range v.Refused {
		if r {
			n++
		}
	}
	return n
}

func TestRateBoundary(t *testing.T) {
	var reqs []Request
	for i := 0; i < 5; i++ {
		reqs = append(reqs, req("192.0.2.1", time.Duration(i)*100*time.Millisecond))
	}
	v := RateLimit(reqs, 3, false, nil)
	if count(v) != 1 || !v.Refused[4] {
		t.Fatalf("refused = %v, want only the fifth", v.Refused)
	}
}

func TestRefusedNotCounted(t *testing.T) {
	var reqs []Request
	for i := 0; i < 104; i++ {
		reqs = append(reqs, req("192.0.2.1", time.Duration(i)*time.Millisecond))
	}
	reqs = append(reqs, req("192.0.2.1", 20*time.Second))
	v := RateLimit(reqs, 3, false, nil)
	if count(v) != 100 || v.Refused[104] {
		t.Fatalf("refused %d, last %v", count(v), v.Refused[104])
	}
}

func TestExpiry(t *testing.T) {
	var reqs []Request
	for i := 0; i < 4; i++ {
		reqs = append(reqs, req("192.0.2.1", 0))
	}
	reqs = append(reqs, req("192.0.2.1", 31*time.Second))
	if v := RateLimit(reqs, 3, false, nil); v.Refused[4] {
		t.Fatal("entry should have expired")
	}
}

func TestUnsortedInput(t *testing.T) {
	reqs := []Request{req("192.0.2.1", 40*time.Second), req("192.0.2.1", 0), req("192.0.2.1", time.Millisecond)}
	SortByTime(reqs)
	if v := RateLimit(reqs, 0, false, nil); count(v) != 1 || !v.Refused[1] {
		t.Fatalf("refused = %v", v.Refused)
	}
}

func TestStaticAndAllowlist(t *testing.T) {
	static := req("192.0.2.1", time.Millisecond)
	static.Static = true
	reqs := []Request{req("192.0.2.1", 0), static, req("192.0.2.1", 2*time.Millisecond)}
	v := RateLimit(reqs, 0, true, nil)
	if v.Refused[1] || !v.Refused[2] {
		t.Fatalf("static: %v", v.Refused)
	}
	allow := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	if count(RateLimit(reqs, 0, false, allow)) != 0 {
		t.Fatal("allowlisted address refused")
	}
}

func TestBlockCIDR(t *testing.T) {
	reqs := []Request{req("203.0.113.7", 0), req("198.51.100.1", 0), req("203.0.113.8", 0)}
	v := Block(reqs, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		[]netip.Prefix{netip.MustParsePrefix("203.0.113.8/32")})
	if !v.Refused[0] || v.Refused[1] || v.Refused[2] {
		t.Fatalf("refused = %v", v.Refused)
	}
}

func TestFromLineCloudflare(t *testing.T) {
	const cf = "104.16.0.1"
	r, ok := FromLine(haproxylog.Line{Time: t0, ClientIP: cf, Visitor: "203.0.113.7", Marked: true, Path: "/a.CSS"})
	if !ok || r.IP.String() != "203.0.113.7" || !r.Static {
		t.Fatalf("marked: %+v %v", r, ok)
	}
	if _, ok := FromLine(haproxylog.Line{Time: t0, ClientIP: cf, Visitor: cf}); ok {
		t.Fatal("unmarked Cloudflare line is assessable")
	}
	if _, ok := FromLine(haproxylog.Line{Time: t0, ClientIP: cf, Visitor: cf, Marked: true}); ok {
		t.Fatal("Cloudflare line without a forwarded address is assessable")
	}
	r, ok = FromLine(haproxylog.Line{Time: t0, ClientIP: "198.51.100.1", Visitor: "203.0.113.7", Marked: true})
	if !ok || r.IP.String() != "198.51.100.1" {
		t.Fatalf("forged header trusted: %+v", r)
	}
}

func TestRateIgnoresIPv6(t *testing.T) {
	reqs := []Request{req("2001:db8::1", 0), req("2001:db8::1", time.Millisecond)}
	if count(RateLimit(reqs, 0, false, nil)) != 0 {
		t.Fatal("a type ip table never holds an IPv6 address")
	}
}
