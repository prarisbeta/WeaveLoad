package web

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/cachelog"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/runtime"
	"haproxy-gui/internal/store"
)

// cacheStatsTTL is how long the day's log figures are reused.
const cacheStatsTTL = time.Minute

// CachePage serves the static file cache settings, per pool.
type CachePage struct {
	Service   *PoolService
	Templates *template.Template
	LogPath   string
	Show      func() (map[string]runtime.CacheUse, error)

	mu    sync.Mutex
	at    time.Time
	key   string
	stats map[string]cachelog.Pool
}

type cacheExt struct {
	Ext     string
	Checked bool
}

type cacheGroup struct {
	Label string
	Exts  []cacheExt
}

var cacheGroups = []struct{ label, exts string }{
	{"CSS dan JavaScript", ".css .js .mjs .map"},
	{"Gambar", ".png .jpg .jpeg .gif .webp .avif .svg .ico .bmp"},
	{"Font", ".woff .woff2 .ttf .otf .eot"},
	{"Video dan audio", ".mp4 .webm .mp3 .ogg .wav"},
}

type cachePool struct {
	Name        string
	State       string // "Cache aktif", "Hanya gzip" or "Mati"
	Spec        haproxycfg.CacheSpec
	Known       []string // host names the pool is seen to serve
	DomainsText string
	Groups      []cacheGroup
	Requests    int
	Hits        int
	HitPercent  int
	HitBytes    int64
	Objects     int
	UsedBytes   int64
	Truncated   bool
}

type cacheView struct {
	Chrome
	Notice    string
	Pools     []cachePool
	CanSave   bool
	Error     string // the config could not be read
	LogError  string
	ShowError string
	Active    int
	Reserved  int
	MaxTotal  int
	Hits      int
	HitBytes  int64
}

// summary reads the last day of the log for the pools that cache, reusing the
// answer for a minute: the log can be large.
func (p *CachePage) summary(ctx context.Context, exts map[string][]string) (map[string]cachelog.Pool, error) {
	key := fmt.Sprint(exts)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stats != nil && key == p.key && time.Since(p.at) < cacheStatsTTL {
		return p.stats, nil
	}
	got, err := cachelog.Summarize(ctx, p.LogPath, time.Now().Add(-24*time.Hour), exts)
	if err != nil {
		return nil, err
	}
	p.stats, p.key, p.at = got, key, time.Now()
	return got, nil
}

// cacheExtensions maps every caching pool to its file types.
func cacheExtensions(content string) map[string][]string {
	exts := map[string][]string{}
	for _, name := range haproxycfg.HTTPBackends(content) {
		if s, ok := haproxycfg.CacheOf(content, name); ok && s.Cache {
			exts[name] = s.Extensions
		}
	}
	return exts
}

// Page is GET /cache.
func (p *CachePage) Page(w http.ResponseWriter, r *http.Request) {
	v := &cacheView{Chrome: NewChrome(r, "cache"), Notice: takeFlash(w, r), MaxTotal: haproxycfg.CacheMaxTotalMB}
	v.CanSave = v.User.Role.Can(store.CapManageConfig)
	content, err := p.Service.Config.Active()
	if err != nil {
		v.Error = err.Error()
		renderTemplate(w, p.Templates, "cache.html", v)
		return
	}
	exts := cacheExtensions(content)
	var stats map[string]cachelog.Pool
	if len(exts) > 0 {
		if stats, err = p.summary(r.Context(), exts); err != nil {
			v.LogError = err.Error()
		}
	}
	var uses map[string]runtime.CacheUse
	if p.Show != nil {
		if uses, err = p.Show(); err != nil {
			v.ShowError = err.Error()
		}
	}
	for _, name := range haproxycfg.HTTPBackends(content) {
		spec, ok := haproxycfg.CacheOf(content, name)
		if !ok {
			spec = haproxycfg.DefaultCacheSpec()
		}
		known := haproxycfg.PoolDomains(content, name)
		if len(known) == 0 {
			known, _ = p.Service.poolDomainsFromMaps(name) // unreadable maps only cost the hint
		}
		c := cachePool{Name: name, State: "Mati", Spec: spec, Known: known,
			DomainsText: strings.Join(spec.Domains, "\n")}
		for _, g := range cacheGroups {
			group := cacheGroup{Label: g.label}
			for _, e := range strings.Fields(g.exts) {
				group.Exts = append(group.Exts, cacheExt{e, slices.Contains(spec.Extensions, e)})
			}
			c.Groups = append(c.Groups, group)
		}
		switch {
		case ok && spec.Cache:
			c.State = "Cache aktif"
			v.Active++
			v.Reserved += spec.SizeMB
			s, use := stats[name], uses[haproxycfg.CacheName(name)]
			c.Requests, c.Hits, c.HitBytes, c.Truncated = s.Requests, s.Hits, s.HitBytes, s.Truncated
			c.Objects, c.UsedBytes = use.Objects, use.Bytes
			if s.Requests > 0 {
				c.HitPercent = s.Hits * 100 / s.Requests
			}
			v.Hits += s.Hits
			v.HitBytes += s.HitBytes
		case ok && spec.Gzip:
			c.State = "Hanya gzip"
		}
		v.Pools = append(v.Pools, c)
	}
	renderTemplate(w, p.Templates, "cache.html", v)
}

func cacheSpecFromForm(r *http.Request) haproxycfg.CacheSpec {
	num := func(name string) int {
		n, _ := strconv.Atoi(strings.TrimSpace(r.PostForm.Get(name)))
		return n
	}
	return haproxycfg.CacheSpec{
		Cache: r.PostForm.Get("cache") == "1", Gzip: r.PostForm.Get("gzip") == "1", Shared: r.PostForm.Get("shared") == "1",
		SizeMB: num("size"), ObjectKB: num("object"), MaxAgeSec: num("age"),
		Extensions: r.PostForm["ext"],
		Domains:    strings.FieldsFunc(r.PostForm.Get("domains"), func(c rune) bool { return strings.ContainsRune(", \t\r\n", c) }),
	}
}

type cachePreview struct {
	Config     string // the lines that will be in the backend
	Error      string
	Validation poolResult
	Spec       haproxycfg.CacheSpec // as submitted, for the summary
}

// Preview is POST /api/cache/{pool}/preview: nothing is changed.
func (p *CachePage) Preview(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	out := cachePreview{Spec: cacheSpecFromForm(r)}
	content, err := p.Service.Config.Active()
	if err == nil {
		var updated string
		pool := r.PathValue("pool")
		if updated, err = haproxycfg.SetCache(content, pool, out.Spec); err == nil {
			out.Config = haproxycfg.CacheText(updated, pool)
			v, verr := p.Service.Config.Validate(updated)
			out.Validation, err = poolResult{OK: v.OK, Output: v.Output}, verr
		}
	}
	if err != nil {
		out.Error = err.Error()
	}
	renderTemplate(w, p.Templates, "cache_preview.html", out)
}

// change applies edit to the active config and goes back to the page with a
// notice.
func (p *CachePage) change(w http.ResponseWriter, r *http.Request, action, target, line, done string, edit func(string) (string, error)) {
	p.Service.mu.Lock()
	defer p.Service.mu.Unlock()

	notice := func() string {
		content, err := p.Service.Config.Active()
		if err != nil {
			return "Gagal: konfigurasi tidak bisa dibaca: " + err.Error()
		}
		updated, err := edit(content)
		if err != nil {
			return "Gagal: " + err.Error()
		}
		res, ok, fail := p.Service.applyConfig(r, action, target, line, updated)
		switch {
		case fail != nil:
			return "Gagal: " + fail.msg
		case !ok:
			return "Gagal: " + res.Message
		}
		p.mu.Lock()
		p.stats = nil
		p.mu.Unlock()
		return done
	}()
	http.SetCookie(w, &http.Cookie{
		Name: "policy_notice", Value: url.QueryEscape(notice), Path: "/",
		MaxAge: 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/cache", http.StatusSeeOther)
}

// Save is POST /api/cache/{pool}.
func (p *CachePage) Save(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	pool, spec := r.PathValue("pool"), cacheSpecFromForm(r)
	line := fmt.Sprintf("cache=%t gzip=%t shared=%t size=%dMB", spec.Cache, spec.Gzip, spec.Shared, spec.SizeMB)
	p.change(w, r, "cache.set", pool, line, "Pengaturan cache "+pool+" diterapkan dan HAProxy dimuat ulang.",
		func(content string) (string, error) { return haproxycfg.SetCache(content, pool, spec) })
}

// Flush is POST /api/cache-flush: applying the active config reloads HAProxy,
// and a new process starts with empty caches.
func (p *CachePage) Flush(w http.ResponseWriter, r *http.Request) {
	u, _ := auth.UserFromContext(r.Context())
	p.change(w, r, "cache.flush", "semua pool", "cache flushed by "+u.Email, "Semua cache dikosongkan dan HAProxy dimuat ulang.",
		func(content string) (string, error) { return content, nil })
}
