package haproxycfg

import (
	"reflect"
	"strings"
	"testing"
)

const cacheCfg = `global
        daemon

defaults
        mode http

frontend http_in
        bind :80
        default_backend http_oms

backend http_oms
        server node1 10.0.0.1:80 check
        timeout server 30s

backend https_oms
        server node1 10.0.0.1:443 check

backend empty_pool
        timeout server 30s

backend db
        mode tcp
        server db1 10.0.0.2:3306
`

func cacheSpec(change func(*CacheSpec)) CacheSpec {
	s := DefaultCacheSpec()
	s.Cache = true
	if change != nil {
		change(&s)
	}
	return s
}

func mustCache(t *testing.T, content, pool string, s CacheSpec) string {
	t.Helper()
	out, err := SetCache(content, pool, s)
	if err != nil {
		t.Fatalf("SetCache %s: %v", pool, err)
	}
	return out
}

// backendText is one pool's section as written, up to the next section.
func backendText(content, pool string) string {
	_, rest, _ := strings.Cut(content, "\nbackend "+pool+"\n")
	if i := strings.Index(rest, "\nbackend "); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

func TestSetCache_WritesSectionAndBackendBlock(t *testing.T) {
	out := mustCache(t, cacheCfg, "https_oms", cacheSpec(nil))
	for _, want := range []string{"cache gui_https_oms\n", "total-max-size 16", "max-object-size 524288", "max-age 3600", "process-vary on"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	b := backendText(out, "https_oms")
	server, filter := strings.Index(b, "server node1"), strings.Index(b, "filter cache gui_https_oms")
	use, keep := strings.Index(b, "http-request cache-use"), strings.Index(b, "http-response cache-store")
	if server < 0 || !(server < filter && filter < use && use < keep) {
		t.Errorf("wrong order in backend:\n%s", b)
	}
	if strings.Contains(b, "compression") {
		t.Errorf("compression written though off:\n%s", b)
	}
}

func TestSetCache_DomainsAndShared(t *testing.T) {
	all := backendText(mustCache(t, cacheCfg, "http_oms", cacheSpec(nil)), "http_oms")
	if strings.Contains(all, "gc_host") || !strings.Contains(all, "!gc_cookie") || !strings.Contains(all, "!gc_auth") {
		t.Errorf("default conditions wrong:\n%s", all)
	}
	some := backendText(mustCache(t, cacheCfg, "http_oms", cacheSpec(func(s *CacheSpec) {
		s.Domains, s.Shared = []string{"A.id", "b.id"}, true
	})), "http_oms")
	if !strings.Contains(some, "-m str a.id b.id") || !strings.Contains(some, "if gc_host gc_static gc_get !gc_auth\n") {
		t.Errorf("domains/shared wrong:\n%s", some)
	}
}

func TestSetCache_GzipOnly(t *testing.T) {
	out := mustCache(t, cacheCfg, "http_oms", cacheSpec(func(s *CacheSpec) { s.Cache, s.Gzip = false, true }))
	b := backendText(out, "http_oms")
	if !strings.Contains(b, "filter compression") || !strings.Contains(b, "compression algo gzip") ||
		!strings.Contains(b, "compression type text/css text/javascript application/javascript image/svg+xml") {
		t.Errorf("no compression:\n%s", b)
	}
	if strings.Contains(out, "cache-use") || strings.Contains(out, "total-max-size") {
		t.Errorf("cache written though off:\n%s", out)
	}
}

func TestSetCache_RoundTrip(t *testing.T) {
	spec := cacheSpec(func(s *CacheSpec) { s.Gzip, s.Domains, s.SizeMB = true, []string{"a.id"}, 32 })
	for _, cfg := range []string{cacheCfg, strings.ReplaceAll(cacheCfg, "\n", "\r\n")} {
		once := mustCache(t, cfg, "https_oms", spec)
		if twice := mustCache(t, once, "https_oms", spec); twice != once {
			t.Errorf("second apply changed the text:\n%q\n%q", once, twice)
		}
		got, ok := CacheOf(once, "https_oms")
		if !ok || !reflect.DeepEqual(got, spec) {
			t.Errorf("CacheOf = %+v, %v, want %+v", got, ok, spec)
		}
		if strings.Contains(cfg, "\r") && strings.Count(once, "\n") != strings.Count(once, "\r\n") {
			t.Errorf("mixed line endings: %q", once)
		}
		off := mustCache(t, once, "https_oms", cacheSpec(func(s *CacheSpec) { s.Cache = false }))
		if off != cfg {
			t.Errorf("off did not restore:\n%q\n%q", off, cfg)
		}
	}
}

func TestSetCache_OnlyThatPool(t *testing.T) {
	one := mustCache(t, cacheCfg, "http_oms", cacheSpec(nil))
	two := mustCache(t, one, "https_oms", cacheSpec(nil))
	if backendText(two, "http_oms") != backendText(one, "http_oms") {
		t.Error("the other pool changed")
	}
	off := mustCache(t, two, "http_oms", cacheSpec(func(s *CacheSpec) { s.Cache = false }))
	if _, ok := CacheOf(off, "https_oms"); !ok || strings.Contains(off, "gui_http_oms") || !strings.Contains(off, "cache gui_https_oms") {
		t.Errorf("removing one pool damaged the other:\n%s", off)
	}
}

func TestSetCache_Rejects(t *testing.T) {
	bad := map[string]func(*CacheSpec){
		"domain":       func(s *CacheSpec) { s.Domains = []string{"a.id b.id"} },
		"extension":    func(s *CacheSpec) { s.Extensions = []string{".php"} },
		"no extension": func(s *CacheSpec) { s.Extensions = nil },
		"size 0":       func(s *CacheSpec) { s.SizeMB = 0 },
		"size 513":     func(s *CacheSpec) { s.SizeMB = 513 },
		"object":       func(s *CacheSpec) { s.SizeMB, s.ObjectKB = 1, 513 },
		"age 59":       func(s *CacheSpec) { s.MaxAgeSec = 59 },
		"age 86401":    func(s *CacheSpec) { s.MaxAgeSec = 86401 },
	}
	for name, change := range bad {
		if _, err := SetCache(cacheCfg, "http_oms", cacheSpec(change)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, pool := range []string{"nope", "db"} {
		if _, err := SetCache(cacheCfg, pool, cacheSpec(nil)); err == nil {
			t.Errorf("pool %s: accepted", pool)
		}
	}
	tcpDefaults := strings.Replace(cacheCfg, "mode http", "mode tcp", 1)
	if _, err := SetCache(tcpDefaults, "http_oms", cacheSpec(nil)); err == nil {
		t.Error("tcp mode from defaults: accepted")
	}
}

func TestSetCache_TotalSize(t *testing.T) {
	size := func(mb int) CacheSpec { return cacheSpec(func(s *CacheSpec) { s.SizeMB = mb }) }
	one := mustCache(t, cacheCfg, "http_oms", size(256))
	mustCache(t, one, "http_oms", size(512))
	two := mustCache(t, one, "https_oms", size(256))
	if _, err := SetCache(two, "https_oms", size(257)); err == nil {
		t.Error("total 513 accepted")
	}
}

func TestSetCache_MemberAddedToEmptyPool(t *testing.T) {
	on := mustCache(t, cacheCfg, "empty_pool", cacheSpec(nil))
	added, _, err := AddMember(on, "empty_pool", MemberSpec{Name: "n1", Host: "10.0.0.9", Port: "80"})
	if err != nil {
		t.Fatal(err)
	}
	if b := backendText(added, "empty_pool"); strings.Index(b, "server n1") > strings.Index(b, CacheBegin) {
		t.Errorf("server landed inside or after the block:\n%s", b)
	}
	off := mustCache(t, added, "empty_pool", cacheSpec(func(s *CacheSpec) { s.Cache = false }))
	if !strings.Contains(off, "server n1 10.0.0.9:80") || strings.Contains(off, "cache") {
		t.Errorf("turning off lost the server or left the block:\n%s", off)
	}
}

func TestSetCache_WithRateLimit(t *testing.T) {
	on := mustCache(t, cacheCfg, "http_oms", cacheSpec(nil))
	both, _, err := SetRateLimit(on, "http_oms", RateLimitSpec{RPS: 20, Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	b := backendText(both, "http_oms")
	if strings.Index(b, "haproxy-gui:rate-limit") > strings.Index(b, CacheBegin) || strings.Index(b, "deny_status 429") > strings.Index(b, "cache-use") {
		t.Errorf("rate limit does not precede the cache:\n%s", b)
	}
	noLimit, err := RemoveRateLimit(both, "http_oms")
	if err != nil || noLimit != on {
		t.Errorf("removing the limit: %v\n%s", err, noLimit)
	}
	noCache := mustCache(t, both, "http_oms", cacheSpec(func(s *CacheSpec) { s.Cache = false }))
	if p, _ := Parse(noCache).Pool("http_oms"); p.RateLimit == nil || strings.Contains(noCache, "cache") {
		t.Errorf("removing the cache damaged the limit:\n%s", noCache)
	}
}

func TestDeletePool_RemovesItsCache(t *testing.T) {
	for _, pool := range []string{"http_oms", "https_oms", "empty_pool"} {
		on := mustCache(t, cacheCfg, pool, cacheSpec(nil))
		out, err := DeletePool(on, pool)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "gui_") || strings.Contains(out, CacheBegin) || strings.Contains(out, "gc_") {
			t.Errorf("%s: cache left behind:\n%s", pool, out)
		}
	}
}

func TestSetCache_OnlyStaticContentTypes(t *testing.T) {
	b := backendText(mustCache(t, cacheCfg, "http_oms", cacheSpec(func(s *CacheSpec) { s.Shared = true })), "http_oms")
	if !strings.Contains(b, "acl gc_type") || strings.Contains(b, "text/html") || strings.Contains(b, "json") {
		t.Fatalf("no type list:\n%s", b)
	}
	for _, l := range strings.Split(b, "\n") {
		if strings.Contains(l, "set-header Cache-Control") || strings.Contains(l, "cache-store") {
			if !strings.Contains(l, " gc_type ") {
				t.Errorf("type not checked: %s", l)
			}
		}
	}
	for _, h := range []string{"Authorization", "X-Api-Key", "X-Auth-Token", "X-Access-Token"} {
		if !strings.Contains(b, "req.hdr("+h+") -m found") {
			t.Errorf("%s not excluded:\n%s", h, b)
		}
	}
}

func TestSetCache_StickyCookieAloneStillCaches(t *testing.T) {
	cfg := strings.Replace(cacheCfg, "backend https_oms\n", "backend https_oms\n        cookie SRV insert indirect nocache\n", 1)
	b := backendText(mustCache(t, cfg, "https_oms", cacheSpec(nil)), "https_oms")
	for _, want := range []string{"req.cook(SRV) -m found", "req.cook_cnt eq 1", "!gc_auth gc_sticky gc_one_cookie"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q:\n%s", want, b)
		}
	}
}

func TestSetCache_DamagedBlockIsRefused(t *testing.T) {
	on := mustCache(t, cacheCfg, "http_oms", cacheSpec(nil))
	noEnd := strings.Replace(on, cacheIndent+CacheEnd+"\n", "", 1)
	added := strings.Replace(on, cacheIndent+CacheEnd, cacheIndent+"http-request deny if { path /secret.css }\n"+cacheIndent+CacheEnd, 1)
	for name, cfg := range map[string]string{"no end": noEnd, "hand line": added} {
		if len(Parse(cfg).Pools) != 4 {
			t.Errorf("%s: parser lost pools: %d", name, len(Parse(cfg).Pools))
		}
		for _, s := range []CacheSpec{cacheSpec(nil), cacheSpec(func(s *CacheSpec) { s.Cache = false })} {
			if _, err := SetCache(cfg, "http_oms", s); err == nil {
				t.Errorf("%s: cache=%v accepted", name, s.Cache)
			}
		}
	}
}
