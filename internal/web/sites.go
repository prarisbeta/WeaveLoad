package web

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"haproxy-gui/internal/haproxylog"
)

const siteListTTL = 30 * time.Second

// SiteList reads the domains from the host routing maps.
type SiteList struct {
	httpMap, httpsMap string
	now               func() time.Time

	mu    sync.Mutex
	at    time.Time
	sites []string
}

// NewSiteList reads the two maps; empty paths mean the usual files.
func NewSiteList(httpMap, httpsMap string, now func() time.Time) *SiteList {
	if httpMap == "" {
		httpMap = defaultHTTPMap
	}
	if httpsMap == "" {
		httpsMap = defaultHTTPSMap
	}
	return &SiteList{httpMap: httpMap, httpsMap: httpsMap, now: now}
}

// List returns the domains of both maps, sorted. It fails only when neither
// map can be read.
func (l *SiteList) List() ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.at.IsZero() && l.now().Sub(l.at) < siteListTTL {
		return l.sites, nil
	}
	seen := map[string]bool{}
	read := 0
	for _, path := range []string{l.httpMap, l.httpsMap} {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		entries, err := readMapFile(path, true)
		if err != nil {
			continue
		}
		read++
		for _, e := range entries {
			if h := haproxylog.NormalizeHost(e.Key); h != "" {
				seen[h] = true
			}
		}
	}
	if read == 0 {
		return nil, fmt.Errorf("no host map is readable: %s, %s", l.httpMap, l.httpsMap)
	}
	sites := make([]string, 0, len(seen))
	for s := range seen {
		sites = append(sites, s)
	}
	sort.Strings(sites)
	l.sites, l.at = sites, l.now()
	return sites, nil
}
