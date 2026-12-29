package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"haproxy-gui/internal/haproxylog"
)

// Scope is the domain and time range a scoped page is showing.
type Scope struct {
	Site    string // "" means every domain
	Range   string // "1h", "24h" or, on pages that offer it, "7d"
	Unknown bool   // ?site= named a domain that is in no map
	Window  time.Duration
	Step    time.Duration
}

// ParseScope reads ?site= and ?range=. Only a domain in sites is accepted.
// more names the ranges the page offers beyond 1h and 24h.
func ParseScope(r *http.Request, sites []string, more ...string) Scope {
	s := Scope{Range: "24h", Window: 24 * time.Hour, Step: 15 * time.Minute}
	q := r.URL.Query()
	switch q.Get("range") {
	case "1h":
		s.Range, s.Window, s.Step = "1h", time.Hour, time.Minute
	case "7d":
		if slices.Contains(more, "7d") {
			s.Range, s.Window, s.Step = "7d", 7*24*time.Hour, 2*time.Hour
		}
	}
	if site := haproxylog.NormalizeHost(q.Get("site")); site != "" {
		if slices.Contains(sites, site) {
			s.Site = site
		} else {
			s.Unknown = true
		}
	}
	return s
}

// Link appends the scope to path, leaving out the defaults.
func (s Scope) Link(path string) string {
	v := url.Values{}
	if s.Site != "" {
		v.Set("site", s.Site)
	}
	if s.Range != "" && s.Range != "24h" {
		v.Set("range", s.Range)
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

// WithScope returns a copy of c for a page that filters by s.
func (c Chrome) WithScope(s Scope) Chrome {
	c.Scope, c.Scoped = s, true
	return c
}

// SiteLink is where picking a domain goes: the same page when it can filter,
// the traffic page otherwise. "" means every domain.
func (c Chrome) SiteLink(site string) string {
	s := c.Scope
	s.Site = site
	path := "/traffic"
	if c.Scoped && c.Active != "traffic" {
		path = c.path()
	}
	if path == c.path() {
		return c.kept(s.Link(path))
	}
	return s.Link(path)
}

// Keeping returns a copy of c whose domain and range links carry the request's
// values of keys, so switching either does not lose a search.
func (c Chrome) Keeping(r *http.Request, keys ...string) Chrome {
	c.Keep = url.Values{}
	for _, k := range keys {
		if v := r.URL.Query().Get(k); v != "" {
			c.Keep.Set(k, v)
		}
	}
	return c
}

// path is the address of the current scoped page.
func (c Chrome) path() string {
	if c.Active == "dashboard" {
		return "/"
	}
	return "/" + c.Active
}

// kept adds the kept values to link.
func (c Chrome) kept(link string) string {
	if len(c.Keep) == 0 {
		return link
	}
	path, query, _ := strings.Cut(link, "?")
	v, err := url.ParseQuery(query)
	if err != nil {
		return link
	}
	for k := range c.Keep {
		v.Set(k, c.Keep.Get(k))
	}
	return path + "?" + v.Encode()
}

// RangeLink is the current scoped page with another time range.
func (c Chrome) RangeLink(r string) string {
	s := c.Scope
	s.Range = r
	return c.kept(s.Link(c.path()))
}
