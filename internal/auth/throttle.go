package auth

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	loginWindow = 15 * time.Minute
	// Attempts allowed within loginWindow before further ones are refused.
	perClientAccount = 5  // one address on one account
	perClient        = 20 // one address on any account
	perAccount       = 30 // any address on one account, against spread-out guessing
	// maxThrottleKeys bounds memory: callers choose user names.
	maxThrottleKeys = 10000
	maxNameLength   = 128
)

// loginThrottle counts recent password attempts. The zero value is ready.
type loginThrottle struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

type throttleKey struct {
	key   string
	limit int
}

// throttleKeys are the counters one attempt falls under. client is empty when
// the real address is unknown, and then nothing is counted per address: behind
// the proxy that would lock every administrator out together.
func throttleKeys(client, name string) []throttleKey {
	name = strings.ToLower(name)
	if len(name) > maxNameLength {
		name = name[:maxNameLength]
	}
	keys := []throttleKey{{"u|" + name, perAccount}}
	if client == "" {
		// Without an address the account counter is the only one.
		return keys
	}
	return append(keys, throttleKey{"c|" + client, perClient}, throttleKey{"cu|" + client + "|" + name, perClientAccount})
}

// take counts one attempt, or refuses it and says how long to wait. Counting
// before the password is checked keeps parallel requests within the limit.
func (t *loginThrottle) take(keys []throttleKey, now time.Time) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.hits == nil {
		t.hits = map[string][]time.Time{}
	}
	for _, k := range keys {
		recent := t.recent(k.key, now)
		if len(recent) >= k.limit {
			return recent[len(recent)-k.limit].Add(loginWindow).Sub(now), false
		}
	}
	if len(t.hits) >= maxThrottleKeys {
		for key := range t.hits {
			t.recent(key, now)
		}
	}
	for _, k := range keys {
		if _, known := t.hits[k.key]; known || len(t.hits) < maxThrottleKeys {
			t.hits[k.key] = append(t.hits[k.key], now)
		}
	}
	return 0, true
}

// recent drops the attempts that left the window and returns the rest.
func (t *loginThrottle) recent(key string, now time.Time) []time.Time {
	all := t.hits[key]
	i := 0
	for i < len(all) && now.Sub(all[i]) >= loginWindow {
		i++
	}
	if i == len(all) {
		delete(t.hits, key)
		return nil
	}
	t.hits[key] = all[i:]
	return all[i:]
}

// succeeded clears an account's counters after a full login. The address
// counter only gets its one attempt back, so owning one account does not buy
// unlimited guesses at others.
func (t *loginThrottle) succeeded(client string, names ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, name := range names {
		for _, k := range throttleKeys(client, name) {
			if k.limit != perClient {
				delete(t.hits, k.key)
			}
		}
	}
	if hits := t.hits["c|"+client]; len(hits) > 0 {
		t.hits["c|"+client] = hits[:len(hits)-1]
	}
}

// loginClient is the address a login comes from. Behind the local proxy it is
// the last X-Forwarded-For value, the one the proxy added itself; anything a
// client sent sits before it. It returns "" when the proxy added none.
func loginClient(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !peer.Unmap().IsLoopback() {
		return host
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return ""
	}
	parts := strings.Split(values[len(values)-1], ",")
	a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1]))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}
