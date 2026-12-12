// Package cluster notices an attack that spreads over many addresses. Each
// IP-keyed detector sees one small client; this groups the clients that share
// a client fingerprint, a network (/24 or /48) or an ASN, so a hundred IPs
// that behave alike read as one attacker.
package cluster

import (
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Member is one client that already tripped a detector.
type Member struct {
	IP          string
	Frontend    string
	Host        string
	Fingerprint string // empty when the log carries no client fingerprint
	ASN         int    // 0 when unknown
	ASOrg       string
	Country     string
	Severity    string
	CTICritical bool
	Requests    int
	At          time.Time
}

// Group is a set of members that share a key.
type Group struct {
	Key  string // "fp:<fingerprint>", "net:<prefix>" or "asn:<number>"
	Kind string // "fp", "net" or "asn"
	// Total counts every distinct IP; Members lists at most Config.MaxListed.
	Total     int
	Members   []Member
	Frontends []string
	Hosts     []string
	Requests  int
	ASOrg     string
	Critical  bool
	// Blockable is false for ASN groups: an ASN holds many legitimate users
	// (mobile carriers, CGNAT), so it is reported and never blocked whole.
	Blockable bool
}

// Config sets when a set of clients counts as one attack.
type Config struct {
	Window          time.Duration
	MinMembers      int
	CriticalMembers int
	MaxListed       int
}

// DefaultConfig is 20 IPs within 5 minutes, critical from 100.
func DefaultConfig() Config {
	return Config{Window: 5 * time.Minute, MinMembers: 20, CriticalMembers: 100, MaxListed: 200}
}

// Aggregator keeps the latest sighting of each IP and groups them on demand.
// It is safe for concurrent use.
type Aggregator struct {
	cfg Config
	mu  sync.Mutex
	ips map[netip.Addr]Member
}

// New returns an empty aggregator.
func New(cfg Config) *Aggregator { return &Aggregator{cfg: cfg, ips: map[netip.Addr]Member{}} }

// Add records m. An IP seen again replaces its earlier sighting and its
// request count accumulates; an unparsable IP is ignored.
func (a *Aggregator) Add(m Member) {
	addr, err := netip.ParseAddr(m.IP)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	m.IP = addr.String()
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.ips[addr]; ok {
		m.Requests += old.Requests
		m.CTICritical = m.CTICritical || old.CTICritical
		if m.Fingerprint == "" {
			m.Fingerprint = old.Fingerprint
		}
	}
	a.ips[addr] = m
}

// Groups returns every group of at least MinMembers distinct IPs seen within
// the window ending at now, largest first. Expired sightings are dropped.
func (a *Aggregator) Groups(now time.Time) []Group {
	a.mu.Lock()
	defer a.mu.Unlock()
	live := map[string][]Member{}
	for addr, m := range a.ips {
		if now.Sub(m.At) > a.cfg.Window {
			delete(a.ips, addr)
			continue
		}
		for _, key := range keysFor(addr, m) {
			live[key] = append(live[key], m)
		}
	}
	var out []Group
	for key, members := range live {
		if len(members) < a.cfg.MinMembers {
			continue
		}
		out = append(out, a.build(key, members))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func keysFor(addr netip.Addr, m Member) []string {
	var keys []string
	if m.Fingerprint != "" {
		keys = append(keys, "fp:"+m.Fingerprint)
	}
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	if p, err := addr.Prefix(bits); err == nil {
		keys = append(keys, "net:"+p.String())
	}
	if m.ASN > 0 {
		keys = append(keys, fmt.Sprintf("asn:%d", m.ASN))
	}
	return keys
}

func (a *Aggregator) build(key string, members []Member) Group {
	sort.Slice(members, func(i, j int) bool { return members[i].IP < members[j].IP })
	g := Group{Key: key, Kind: key[:indexColon(key)], Total: len(members)}
	g.Blockable = g.Kind != "asn"
	frontends, hosts := map[string]bool{}, map[string]bool{}
	for _, m := range members {
		g.Requests += m.Requests
		g.Critical = g.Critical || m.CTICritical
		if m.Frontend != "" {
			frontends[m.Frontend] = true
		}
		if m.Host != "" {
			hosts[m.Host] = true
		}
		if g.ASOrg == "" {
			g.ASOrg = m.ASOrg
		}
	}
	g.Critical = g.Critical || g.Total >= a.cfg.CriticalMembers
	g.Frontends, g.Hosts = sortedKeys(frontends), sortedKeys(hosts)
	if len(members) > a.cfg.MaxListed {
		members = members[:a.cfg.MaxListed]
	}
	g.Members = members
	return g
}

func indexColon(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			return i
		}
	}
	return len(s)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
