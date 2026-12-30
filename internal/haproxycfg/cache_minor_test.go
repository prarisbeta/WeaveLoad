package haproxycfg

import (
	"strings"
	"testing"
)

func cacheOn(domains ...string) CacheSpec {
	s := DefaultCacheSpec()
	s.Cache, s.Domains = true, domains
	return s
}

func TestSetCache_PoolNameTooLong(t *testing.T) {
	for n, ok := range map[int]bool{28: true, 29: false} {
		name := strings.Repeat("a", n)
		_, err := SetCache("defaults\n    mode http\n\nbackend "+name+"\n    server n1 10.0.0.1:80\n", name, cacheOn())
		if (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "28 karakter")) {
			t.Errorf("len %d: err = %v", n, err)
		}
	}
}

func TestSetPoolDomain_RenamesCacheFilter(t *testing.T) {
	for _, health := range []string{"    http-check send meth GET uri / hdr Host old.id\n", ""} {
		cfg, err := SetCache("defaults\n    mode http\n\nbackend web\n"+health+"    server n1 10.0.0.1:80\n", "web", cacheOn("old.id", "keep.id"))
		if err != nil {
			t.Fatal(err)
		}
		out, changes, err := SetPoolDomain(cfg, "web", "old.id", "new.id")
		if err != nil {
			t.Fatal(err)
		}
		s, _ := CacheOf(out, "web")
		if strings.Join(s.Domains, ",") != "new.id,keep.id" || strings.Contains(out, "old.id") || len(changes) == 0 {
			t.Errorf("health=%q domains=%v changes=%v\n%s", health, s.Domains, changes, out)
		}
	}
}
