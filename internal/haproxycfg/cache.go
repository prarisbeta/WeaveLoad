package haproxycfg

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The static file cache is written as two fenced blocks per pool: a top-level
// "cache" section, and the rules at the end of the pool's backend. The begin
// line of the backend block records every setting, so the config is the only
// place they live.
const (
	CacheBegin = "# haproxy-gui:cache begin"
	CacheEnd   = "# haproxy-gui:cache end"

	// CacheMaxTotalMB caps the memory reserved by all pools together.
	CacheMaxTotalMB = 512

	cacheIndent = "        "
)

// CacheSpec is one pool's cache and compression settings.
type CacheSpec struct {
	Cache      bool
	Gzip       bool
	Shared     bool // static files are the same for everyone: ignore cookies
	SizeMB     int
	ObjectKB   int
	MaxAgeSec  int
	Extensions []string
	Domains    []string // empty means every host of the pool
}

// uncachedByDefault are the large media types left unticked.
const uncachedByDefault = " .mp4 .webm .mp3 .ogg .wav "

// DefaultCacheSpec is what a pool that was never configured offers.
func DefaultCacheSpec() CacheSpec {
	s := CacheSpec{SizeMB: 16, ObjectKB: 512, MaxAgeSec: 3600}
	for _, e := range strings.Fields(StaticExtensions) {
		if !strings.Contains(uncachedByDefault, " "+e+" ") {
			s.Extensions = append(s.Extensions, e)
		}
	}
	return s
}

// CacheName is the name of the pool's "cache" section.
func CacheName(pool string) string { return "gui_" + pool }

// CacheOf returns the settings written for pool, false when it has none.
func CacheOf(content, pool string) (CacheSpec, bool) {
	p, ok := Parse(content).Pool(pool)
	if !ok {
		return CacheSpec{}, false
	}
	for _, l := range strings.Split(content, "\n")[p.headerLine+1:] {
		if _, next := sectionHeader(strings.TrimRight(l, "\r")); next {
			break
		}
		rest, found := strings.CutPrefix(strings.TrimSpace(l), CacheBegin)
		if !found || strings.HasPrefix(l, "#") {
			continue
		}
		var s CacheSpec
		for _, f := range strings.Fields(rest) {
			k, v, _ := strings.Cut(f, "=")
			n, _ := strconv.Atoi(v)
			list := strings.FieldsFunc(v, func(r rune) bool { return r == ',' })
			if len(list) == 0 {
				list = nil
			}
			switch k {
			case "cache":
				s.Cache = v == "true"
			case "gzip":
				s.Gzip = v == "true"
			case "shared":
				s.Shared = v == "true"
			case "size":
				s.SizeMB = n
			case "object":
				s.ObjectKB = n
			case "age":
				s.MaxAgeSec = n
			case "ext":
				s.Extensions = list
			case "domains":
				s.Domains = list
			}
		}
		return s, true
	}
	return CacheSpec{}, false
}

// SetCache writes pool's cache settings, replacing earlier ones. With both
// Cache and Gzip off everything the GUI added for the pool is removed.
func SetCache(content, pool string, spec CacheSpec) (string, error) {
	p, ok := Parse(content).Pool(pool)
	if !ok {
		return content, fmt.Errorf("kelompok %q tidak ditemukan di konfigurasi", pool)
	}
	clean := removeCache(content, pool)
	if !spec.Cache && !spec.Gzip {
		return clean, nil
	}
	if p.Kind != "backend" || sectionMode(clean, pool) != "http" {
		return content, fmt.Errorf("kelompok %s bukan backend mode HTTP", pool)
	}
	spec, err := checkCacheSpec(clean, spec)
	if err != nil {
		return content, err
	}
	p, _ = Parse(clean).Pool(pool)
	cr := strings.Contains(content, "\r\n")
	lines := strings.Split(clean, "\n")
	out := slices.Clone(lines[:p.lastBodyLine+1])
	out = append(out, withCR(cacheRules(pool, spec), cr)...)
	out = append(out, lines[p.lastBodyLine+1:]...)

	if spec.Cache {
		end := len(out)
		for end > 0 && out[end-1] == "" {
			end--
		}
		section := []string{"", CacheBegin + " section=" + pool,
			"cache " + CacheName(pool),
			fmt.Sprintf("    total-max-size %d", spec.SizeMB),
			fmt.Sprintf("    max-object-size %d", spec.ObjectKB*1024),
			fmt.Sprintf("    max-age %d", spec.MaxAgeSec),
			"    process-vary on",
			CacheEnd}
		out = slices.Insert(out, end, withCR(section, cr)...)
	}
	return strings.Join(out, "\n"), nil
}

func withCR(lines []string, cr bool) []string {
	if cr {
		for i := range lines {
			lines[i] += "\r"
		}
	}
	return lines
}

// cacheRules is the block at the end of the backend. It must stay last:
// cache-use answers from the cache and no later http-request rule runs.
func cacheRules(pool string, s CacheSpec) []string {
	name := CacheName(pool)
	lines := []string{fmt.Sprintf("%s cache=%t gzip=%t shared=%t size=%d object=%d age=%d ext=%s domains=%s",
		CacheBegin, s.Cache, s.Gzip, s.Shared, s.SizeMB, s.ObjectKB, s.MaxAgeSec,
		strings.Join(s.Extensions, ","), strings.Join(s.Domains, ","))}
	if s.Cache {
		lines = append(lines, "filter cache "+name)
	}
	if s.Gzip {
		lines = append(lines, "filter compression", "compression algo gzip",
			"compression type text/css text/javascript application/javascript image/svg+xml")
	}
	if s.Cache {
		cond := []string{"gc_static", "gc_get", "!gc_auth"}
		if len(s.Domains) > 0 {
			lines = append(lines, "acl gc_host      hdr(host),lower,field(1,:) -m str "+strings.Join(s.Domains, " "))
			cond = append([]string{"gc_host"}, cond...)
		}
		lines = append(lines,
			"acl gc_static    path_end -i "+strings.Join(s.Extensions, " "),
			"acl gc_get       method GET",
			"acl gc_auth      req.hdr(Authorization) -m found")
		if !s.Shared {
			lines = append(lines, "acl gc_cookie    req.hdr(Cookie) -m found")
			cond = append(cond, "!gc_cookie")
		}
		lines = append(lines,
			"http-request set-var(txn.gc) bool(true) if "+strings.Join(cond, " "),
			"http-request cache-use "+name+" if { var(txn.gc) -m bool }",
			fmt.Sprintf(`http-response set-header Cache-Control "public, max-age=%d" if { var(txn.gc) -m bool } { status 200 } !{ res.hdr(Cache-Control) -m found } !{ res.hdr(Set-Cookie) -m found }`, s.MaxAgeSec),
			"http-response cache-store "+name+" if { var(txn.gc) -m bool } !{ res.hdr(Set-Cookie) -m found } !{ res.hdr(Cache-Control) -m sub -i private no-store no-cache }")
	}
	lines = append(lines, CacheEnd)
	for i := range lines {
		lines[i] = cacheIndent + lines[i]
	}
	return lines
}

// removeCache drops pool's two blocks. A server line someone added between the
// markers is kept.
func removeCache(content, pool string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	section, skip := "", false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if _, ok := sectionHeader(strings.TrimRight(l, "\r")); ok && !skip {
			f := strings.Fields(l)
			section = ""
			if f[0] == "backend" && len(f) > 1 {
				section = f[1]
			}
		}
		top := l == strings.TrimLeft(l, " \t")
		switch {
		case !skip && strings.HasPrefix(t, CacheBegin) && top && t == CacheBegin+" section="+pool:
			skip = true
			if n := len(out); n > 0 && strings.TrimSpace(out[n-1]) == "" {
				out = out[:n-1]
			}
		case !skip && strings.HasPrefix(t, CacheBegin) && !top && section == pool:
			skip = true
		case skip && t == CacheEnd:
			skip = false
		case !skip || directive(l) == "server":
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// sectionMode is the mode a backend runs in: its own "mode" line, else the one
// of the last "defaults" before it, else HAProxy's default, tcp.
func sectionMode(content, pool string) string {
	defaults, own, kind, name := "tcp", "", "", ""
	for _, l := range strings.Split(content, "\n") {
		if k, ok := sectionHeader(strings.TrimRight(l, "\r")); ok {
			if name == pool && kind == "backend" {
				break
			}
			kind, name, own = k, "", ""
			if f := strings.Fields(l); len(f) > 1 {
				name = f[1]
			}
			if k == "defaults" {
				defaults = "tcp"
			}
			continue
		}
		if f := strings.Fields(l); len(f) > 1 && f[0] == "mode" {
			switch {
			case kind == "defaults":
				defaults = f[1]
			case kind == "backend" && name == pool:
				own = f[1]
			}
		}
	}
	if own != "" {
		return own
	}
	return defaults
}

// checkCacheSpec validates spec against the config without this pool's own
// blocks, and returns it with domains and extensions in lower case.
func checkCacheSpec(others string, s CacheSpec) (CacheSpec, error) {
	lower := func(in []string) []string {
		var out []string
		for _, v := range in {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	s.Domains, s.Extensions = lower(s.Domains), lower(s.Extensions)
	for _, d := range s.Domains {
		if !ValidDomain(d) {
			return s, fmt.Errorf("%q bukan nama domain yang sah", d)
		}
	}
	allowed := strings.Fields(StaticExtensions)
	for _, e := range s.Extensions {
		if !slices.Contains(allowed, e) {
			return s, fmt.Errorf("ekstensi %q tidak bisa disimpan di cache", e)
		}
	}
	if !s.Cache {
		return s, nil
	}
	switch {
	case len(s.Extensions) == 0:
		return s, errors.New("pilih minimal satu jenis file")
	case s.SizeMB < 1 || s.SizeMB > CacheMaxTotalMB:
		return s, fmt.Errorf("ukuran harus 1-%d MB", CacheMaxTotalMB)
	case s.ObjectKB < 1 || s.ObjectKB > s.SizeMB*512:
		return s, errors.New("objek maksimal harus 1 KB sampai setengah ukuran pool")
	case s.MaxAgeSec < 60 || s.MaxAgeSec > 86400:
		return s, errors.New("umur maksimal harus 60-86400 detik")
	}
	total := s.SizeMB
	for _, p := range Parse(others).Pools {
		if o, ok := CacheOf(others, p.Name); ok && o.Cache {
			total += o.SizeMB
		}
	}
	if total > CacheMaxTotalMB {
		return s, fmt.Errorf("total ukuran semua pool %d MB, melebihi %d MB", total, CacheMaxTotalMB)
	}
	return s, nil
}

// HTTPBackends are the pools a cache can be set on, in config order.
func HTTPBackends(content string) []string {
	var out []string
	for _, p := range Parse(content).Pools {
		if p.Kind == "backend" && sectionMode(content, p.Name) == "http" {
			out = append(out, p.Name)
		}
	}
	return out
}

// CacheText is what the GUI wrote for pool: the cache section and the block in
// the backend.
func CacheText(content, pool string) string {
	rest := strings.Split(removeCache(content, pool), "\n")
	var added []string
	// Both blocks are whole runs of lines, so what removal drops is their text.
	i := 0
	for _, l := range strings.Split(content, "\n") {
		if i < len(rest) && l == rest[i] {
			i++
			continue
		}
		added = append(added, strings.TrimRight(l, "\r"))
	}
	return strings.TrimSpace(strings.Join(added, "\n"))
}
