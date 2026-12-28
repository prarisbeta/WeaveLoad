package web

import (
	"net/http"
	"net/url"
	"slices"
	"time"

	"haproxy-gui/internal/haproxylog"
)

// Scope is the domain and time range a scoped page is showing.
type Scope struct {
	Site    string // "" means every domain
	Range   string // "1h" or "24h"
	Unknown bool   // ?site= named a domain that is in no map
	Window  time.Duration
	Step    time.Duration
}

// ParseScope reads ?site= and ?range=. Only a domain in sites is accepted.
func ParseScope(r *http.Request, sites []string) Scope {
	s := Scope{Range: "1h", Window: time.Hour, Step: time.Minute}
	q := r.URL.Query()
	if q.Get("range") == "24h" {
		s.Range, s.Window, s.Step = "24h", 24*time.Hour, 15*time.Minute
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
	if s.Range == "24h" {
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
	if c.Scoped && c.Active == "logs" {
		path = "/logs"
	}
	return s.Link(path)
}

// RangeLink is the current scoped page with another time range.
func (c Chrome) RangeLink(r string) string {
	s := c.Scope
	s.Range = r
	return s.Link("/" + c.Active)
}
