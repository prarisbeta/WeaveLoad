package security

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"haproxy-gui/internal/store"
)

// WhitelistKey is the settings key the exclusion list is stored under.
const WhitelistKey = "security_whitelist"

// maxWhitelistEntries bounds the list so a bad form post cannot grow it
// without limit.
const maxWhitelistEntries = 500

// SettingsKV is the slice of *store.Store the whitelist persists through.
type SettingsKV interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
}

// Whitelist is a set of IPs and CIDR ranges that detectors ignore: events
// about them are neither stored, scored, alerted on nor offered to the
// Policy Engine. A nil *Whitelist matches nothing.
type Whitelist struct {
	kv       SettingsKV
	mu       sync.RWMutex
	prefixes []netip.Prefix
	entries  []string
}

// NewWhitelist returns a whitelist that persists through kv. Call Load to
// read what was saved earlier.
func NewWhitelist(kv SettingsKV) *Whitelist { return &Whitelist{kv: kv} }

// Load reads the saved list. A list that was never saved is empty, not an error.
func (w *Whitelist) Load() error {
	v, err := w.kv.GetSetting(WhitelistKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return w.set(strings.Fields(v))
}

// Save validates entries, stores them and applies them at once. An invalid
// entry rejects the whole list, so the saved list never changes by halves.
func (w *Whitelist) Save(entries []string) error {
	if _, _, err := parseWhitelist(entries); err != nil {
		return err
	}
	if err := w.set(entries); err != nil {
		return err
	}
	return w.kv.SetSetting(WhitelistKey, strings.Join(w.Entries(), "\n"))
}

func (w *Whitelist) set(entries []string) error {
	prefixes, clean, err := parseWhitelist(entries)
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.prefixes, w.entries = prefixes, clean
	w.mu.Unlock()
	return nil
}

// Entries returns the current list as written (IPs and CIDRs).
func (w *Whitelist) Entries() []string {
	if w == nil {
		return nil
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return append([]string(nil), w.entries...)
}

// Contains reports whether ip is in the list. IPv4-mapped IPv6 addresses
// match their IPv4 form.
func (w *Whitelist) Contains(ip string) bool {
	if w == nil {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	w.mu.RLock()
	defer w.mu.RUnlock()
	for _, p := range w.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseWhitelist(entries []string) ([]netip.Prefix, []string, error) {
	var prefixes []netip.Prefix
	var clean []string
	seen := map[string]bool{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		var p netip.Prefix
		if strings.Contains(e, "/") {
			pp, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, nil, fmt.Errorf("bukan CIDR yang valid: %q", e)
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(e)
			if err != nil {
				return nil, nil, fmt.Errorf("bukan IP yang valid: %q", e)
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, nil, fmt.Errorf("rentang terlalu luas (mencakup semua IP): %q", e)
		}
		seen[e] = true
		prefixes = append(prefixes, p)
		clean = append(clean, e)
		if len(clean) > maxWhitelistEntries {
			return nil, nil, fmt.Errorf("terlalu banyak entri (maksimal %d)", maxWhitelistEntries)
		}
	}
	return prefixes, clean, nil
}

// dropWhitelisted removes detections about whitelisted IPs.
func (r *Runner) dropWhitelisted(dets []Detection) []Detection {
	if (r.Whitelist == nil && r.Allowlist == nil) || len(dets) == 0 {
		return dets
	}
	out := dets[:0:0]
	for _, d := range dets {
		if d.SubjectType == SubjectIP && (r.Whitelist.Contains(d.Subject) || r.Allowlist.Contains(d.Subject)) {
			continue
		}
		out = append(out, d)
	}
	return out
}
