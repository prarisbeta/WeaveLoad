package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"haproxy-gui/internal/cachelog"
	"haproxy-gui/internal/haproxycfg"
)

const cacheFilesPerPage = 50

// filterCacheFiles narrows and orders the files, and returns one page of them.
// sortBy is "size", "last" or anything else for most hits.
func filterCacheFiles(files []cachelog.File, q, host, ext, sortBy string, page int) ([]cachelog.File, int) {
	q = strings.ToLower(q)
	var out []cachelog.File
	for _, f := range files {
		if (q == "" || strings.Contains(strings.ToLower(f.Path), q)) && (host == "" || f.Host == host) && (ext == "" || f.Ext == ext) {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b cachelog.File) int {
		switch sortBy {
		case "size":
			return cmp.Compare(b.Size, a.Size)
		case "last":
			return b.Last.Compare(a.Last)
		}
		return cmp.Compare(b.Hits, a.Hits)
	})
	pages := max(1, (len(out)+cacheFilesPerPage-1)/cacheFilesPerPage)
	page = min(max(page, 1), pages)
	start := (page - 1) * cacheFilesPerPage
	return out[start:min(start+cacheFilesPerPage, len(out))], pages
}

// fileLink is the address to open, "" when the Host a client sent is not a
// plain domain name.
func fileLink(tls bool, host, path string) string {
	if !haproxycfg.ValidDomain(host) || !strings.HasPrefix(path, "/") {
		return ""
	}
	u := url.URL{Scheme: "http", Host: host, Path: path}
	if tls {
		u.Scheme = "https"
	}
	// The log holds the address as it was requested: already escaped.
	if plain, err := url.PathUnescape(path); err == nil {
		u.Path, u.RawPath = plain, path
	}
	return u.String()
}

type cacheFileRow struct {
	cachelog.File
	Link string
}

type cacheFilesView struct {
	Chrome
	Pool         string
	Rows         []cacheFileRow
	Total        int // files before filtering
	Hosts, Exts  []string
	Q, Host, Ext string
	Sort         string
	Page, Pages  int
	Prev, Next   string
	LogError     string
	Truncated    bool
}

// Files is GET /cache/{pool}/files.
func (p *CachePage) Files(w http.ResponseWriter, r *http.Request) {
	pool := r.PathValue("pool")
	content, err := p.Service.Config.Active()
	if err != nil {
		http.Error(w, "Konfigurasi tidak bisa dibaca: "+err.Error(), http.StatusInternalServerError)
		return
	}
	spec, ok := haproxycfg.CacheOf(content, pool)
	if !ok || !spec.Cache {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	v := &cacheFilesView{Chrome: NewChrome(r, "cache"), Pool: pool,
		Q: q.Get("q"), Host: q.Get("host"), Ext: q.Get("ext"), Sort: q.Get("sort")}
	stats, err := p.summary(r.Context(), cacheExtensions(content))
	if err != nil {
		v.LogError = err.Error()
	}
	all := stats[pool]
	v.Total, v.Truncated = len(all.Files), all.Truncated
	for _, f := range all.Files {
		if !slices.Contains(v.Hosts, f.Host) {
			v.Hosts = append(v.Hosts, f.Host)
		}
		if !slices.Contains(v.Exts, f.Ext) {
			v.Exts = append(v.Exts, f.Ext)
		}
	}
	slices.Sort(v.Hosts)
	slices.Sort(v.Exts)
	rows, pages := filterCacheFiles(all.Files, v.Q, v.Host, v.Ext, v.Sort, page)
	v.Page, v.Pages = min(max(page, 1), pages), pages
	for _, f := range rows {
		v.Rows = append(v.Rows, cacheFileRow{f, fileLink(f.TLS, f.Host, f.Path)})
	}
	link := func(n int) string {
		q.Set("page", strconv.Itoa(n))
		return "?" + q.Encode()
	}
	if v.Page > 1 {
		v.Prev = link(v.Page - 1)
	}
	if v.Page < v.Pages {
		v.Next = link(v.Page + 1)
	}
	renderTemplate(w, p.Templates, "cache_files.html", v)
}
