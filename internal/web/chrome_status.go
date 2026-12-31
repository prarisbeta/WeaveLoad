package web

import (
	"net/http"
	"sync"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

// ChromeStatus is what the header shows: whether the runtime answers, and
// how many items wait for a decision (shown only to users who may view
// security data).
type ChromeStatus struct {
	Known     bool
	Connected bool
	Attention int // Pending + Alerts + Incidents
	Pending   int
	Alerts    int
	Incidents int
	ShowBell  bool
}

// ChromeProbe computes ChromeStatus for one request.
type ChromeProbe func(r *http.Request) ChromeStatus

var (
	chromeProbeMu sync.RWMutex
	chromeProbe   ChromeProbe
)

// SetChromeProbe installs the probe used by NewChrome. Nil disables it.
func SetChromeProbe(p ChromeProbe) {
	chromeProbeMu.Lock()
	defer chromeProbeMu.Unlock()
	chromeProbe = p
}

func currentChromeProbe() ChromeProbe {
	chromeProbeMu.RLock()
	defer chromeProbeMu.RUnlock()
	return chromeProbe
}

// NewChromeProbe builds a probe that checks the runtime through stats and
// counts attention items. The connection result and the count are cached for
// ttl; the per-user bell decision is made on every call.
func NewChromeProbe(stats StatsSource, attn SecopsStore, ttl time.Duration, now func() time.Time) ChromeProbe {
	var (
		mu       sync.Mutex
		at       time.Time
		cached   ChromeStatus
		haveData bool
	)
	return func(r *http.Request) ChromeStatus {
		u, _ := auth.UserFromContext(r.Context())
		canSee := u.Role.Can(store.CapViewSecurity)
		if stats == nil {
			return ChromeStatus{}
		}
		mu.Lock()
		defer mu.Unlock()
		if !haveData || now().Sub(at) >= ttl {
			cached = ChromeStatus{Known: true}
			if _, err := stats.ShowStat(); err == nil {
				cached.Connected = true
			}
			if canSee && attn != nil {
				a, err := collectAttention(attn)
				if err == nil {
					cached.Attention = a.Total()
					cached.Pending, cached.Alerts, cached.Incidents = len(a.Pending), a.AlertCount, a.IncidentCount
				}
			}
			at = now()
			haveData = true
		}
		out := cached
		out.ShowBell = canSee && attn != nil
		return out
	}
}
