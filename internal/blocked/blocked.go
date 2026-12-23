// Package blocked answers one question for operators and API callers: which
// IPs are being refused right now, and why. It merges the sources that can
// refuse an address into one row per target, so a target blocked by the
// policy engine and also flagged by a detector appears once.
package blocked

import (
	"errors"
	"os"
	"sort"
	"strings"
	"time"

	"haproxy-gui/internal/blockproof"
	"haproxy-gui/internal/store"
)

// Source names, used by the source filter.
const (
	SourceBlocklist = "blocklist" // the blocklist file HAProxy reads
	SourcePolicy    = "policy"    // an executed policy block still in force
	SourceTrap      = "trap_hit"
	SourceCluster   = "cluster_attack"
	SourceCrawler   = "fake_crawler"
	SourceWAF       = "waf_block"
)

// Entry is one refused target.
type Entry struct {
	Target    string
	Sources   []string // every source that names this target, sorted
	Frontend  string
	Host      string
	Reason    string
	Denied    int
	FirstSeen time.Time
	LastSeen  time.Time
	ExpiresAt *time.Time
	EventID   int64
	// Enforced is true when HAProxy refuses the target now; false for a
	// detection, a WAF verdict whose deny rule is not installed, or a block the
	// last test did not find proven.
	Enforced bool
	// ProofStatus is the verdict of the last block test (see blockproof), empty
	// for a target that was not tested or is not on the blocklist.
	ProofStatus    string     `json:"proof_status,omitempty"`
	ProofDetail    string     `json:"proof_detail,omitempty"`
	ProofCheckedAt *time.Time `json:"proof_checked_at,omitempty"`
}

// Blocked reports whether something put the target on the blocklist, as
// opposed to a detection that only names it.
func (e Entry) Blocked() bool {
	return containsStr(e.Sources, SourceBlocklist) || containsStr(e.Sources, SourcePolicy)
}

// Blocklist yields the lines of the blocklist file.
type Blocklist interface {
	Lines() ([]string, error)
}

// Policy lists policy actions by status.
type Policy interface {
	ListPolicyActions(status string, limit int) ([]store.PolicyAction, error)
}

// Events lists security events.
type Events interface {
	ListSecurityEvents(store.SecurityFilter) ([]store.SecurityEvent, int, error)
}

// WAF reports whether the WAF deny rule is installed.
type WAF interface {
	Blocking() bool
}

// Proofs yields the stored block tests by canonical target.
type Proofs interface {
	ListBlockProofs() (map[string]store.BlockProof, error)
}

// Deps are the sources Collect reads. Any nil source is skipped.
type Deps struct {
	Policy    Policy
	Events    Events
	Blocklist Blocklist
	WAF       WAF
	// Proofs, when set, decides whether a blocked target counts as Enforced.
	// Without it a listed target is taken to be refused.
	Proofs Proofs
}

// Query filters the result.
type Query struct {
	Source   string    // one of the Source constants; empty means all
	Frontend string    // exact frontend name; empty means all
	Since    time.Time // zero means no lower bound
}

// eventRules are the detections that refuse or are meant to refuse a target.
var eventRules = []string{SourceTrap, SourceCluster, SourceCrawler, SourceWAF}

// Collect gathers the refused targets, one Entry per target, newest first.
func Collect(deps Deps, q Query, now time.Time) []Entry {
	byTarget := map[string]*Entry{}
	add := func(target string, e Entry) {
		if target == "" {
			return
		}
		cur, ok := byTarget[target]
		if !ok {
			e.Target = target
			byTarget[target] = &e
			cur = &e
		}
		cur.Sources = appendUnique(cur.Sources, e.Sources...)
		cur.Enforced = cur.Enforced || e.Enforced
		cur.Denied += e.Denied
		cur.Frontend = first(cur.Frontend, e.Frontend)
		cur.Host = first(cur.Host, e.Host)
		cur.Reason = first(cur.Reason, e.Reason)
		if cur.EventID == 0 {
			cur.EventID = e.EventID
		}
		if cur.ExpiresAt == nil {
			cur.ExpiresAt = e.ExpiresAt
		}
		if cur.FirstSeen.IsZero() || (!e.FirstSeen.IsZero() && e.FirstSeen.Before(cur.FirstSeen)) {
			cur.FirstSeen = e.FirstSeen
		}
		if e.LastSeen.After(cur.LastSeen) {
			cur.LastSeen = e.LastSeen
		}
	}

	var proofs map[string]store.BlockProof
	if deps.Proofs != nil {
		// Unreadable proofs leave every block unproven, never assumed.
		proofs, _ = deps.Proofs.ListBlockProofs()
	}
	proofOf := func(target string) (store.BlockProof, bool) {
		key, err := blockproof.Key(target)
		if err != nil {
			key = strings.TrimSpace(target)
		}
		p, ok := proofs[key]
		return p, ok
	}
	enforced := func(target string) bool {
		p, _ := proofOf(target)
		return deps.Proofs == nil || p.Status == blockproof.Proven
	}

	if deps.Blocklist != nil {
		if lines, err := deps.Blocklist.Lines(); err == nil {
			for _, target := range ParseBlocklist(strings.Join(lines, "\n")) {
				add(target, Entry{Sources: []string{SourceBlocklist}, Reason: "blocklist file", Enforced: enforced(target)})
			}
		}
	}
	if deps.Policy != nil {
		if acts, err := deps.Policy.ListPolicyActions("executed", 500); err == nil {
			for _, a := range acts {
				if a.Type != "block_ip" || (a.ExpiresAt != nil && !a.ExpiresAt.After(now)) {
					continue
				}
				add(a.Target, Entry{
					Sources: []string{SourcePolicy}, Reason: a.Reason, EventID: a.EventID,
					FirstSeen: a.CreatedAt, LastSeen: a.CreatedAt, ExpiresAt: a.ExpiresAt, Enforced: enforced(a.Target),
				})
			}
		}
	}
	if deps.Events != nil {
		for _, rule := range eventRules {
			if q.Source != "" && q.Source != rule {
				continue
			}
			evs, _, err := deps.Events.ListSecurityEvents(store.SecurityFilter{Rule: rule, Since: q.Since, Limit: 500})
			if err != nil {
				continue
			}
			for _, ev := range evs {
				refused := false
				if rule == SourceWAF && deps.WAF != nil {
					refused = deps.WAF.Blocking()
				}
				frontend, host := evidenceString(ev.Evidence, "frontend", "frontends"), evidenceString(ev.Evidence, "host", "hosts")
				for _, target := range targetsOf(ev) {
					add(target, Entry{
						Sources: []string{rule}, Frontend: frontend, Host: host, Reason: rule,
						Denied: ev.Count, FirstSeen: ev.FirstSeen, LastSeen: ev.LastSeen, EventID: ev.ID, Enforced: refused,
					})
				}
			}
		}
	}

	out := make([]Entry, 0, len(byTarget))
	for _, e := range byTarget {
		if q.Source != "" && !containsStr(e.Sources, q.Source) {
			continue
		}
		if q.Frontend != "" && e.Frontend != q.Frontend {
			continue
		}
		if !q.Since.IsZero() && !e.LastSeen.IsZero() && e.LastSeen.Before(q.Since) {
			continue
		}
		sort.Strings(e.Sources)
		// A listed target is refused only if the test says so, even when the
		// WAF also denies some of its requests.
		if deps.Proofs != nil && e.Blocked() {
			p, _ := proofOf(e.Target)
			e.Enforced = p.Status == blockproof.Proven
		}
		if p, ok := proofOf(e.Target); ok && e.Blocked() {
			at := p.CheckedAt
			e.ProofStatus, e.ProofDetail, e.ProofCheckedAt = p.Status, p.Detail, &at
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].Target < out[j].Target
	})
	return out
}

// targetsOf returns the IP a single-subject event refers to. A cluster event
// names its members, which are refused one by one.
func targetsOf(ev store.SecurityEvent) []string {
	switch ev.SubjectType {
	case "ip":
		return []string{ev.Subject}
	case "cluster":
		return evidenceList(ev.Evidence, "members")
	}
	return nil
}

// evidenceString returns the first string found under keys: a plain string,
// or the first element of a list. Frontend and host are kept in the evidence
// JSON, not in their own columns.
func evidenceString(ev map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := ev[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case []any:
			if len(v) > 0 {
				if s, ok := v[0].(string); ok {
					return s
				}
			}
		}
	}
	return ""
}

func evidenceList(ev map[string]any, key string) []string {
	raw, _ := ev[key].([]any)
	var out []string
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func appendUnique(list []string, add ...string) []string {
	for _, a := range add {
		if !containsStr(list, a) {
			list = append(list, a)
		}
	}
	return list
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ParseBlocklist reads blocklist file text into targets, skipping blank
// lines and comments.
func ParseBlocklist(content string) []string {
	var out []string
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	return out
}

// FileBlocklist reads targets from the blocklist file on disk.
type FileBlocklist struct{ Path string }

// Lines returns the file's lines. A missing file is an empty list.
func (f FileBlocklist) Lines() ([]string, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Split(string(b), "\n"), nil
}

// WAFFunc adapts a function, such as one that reads the live config, to WAF.
type WAFFunc func() bool

// Blocking reports the wrapped result.
func (f WAFFunc) Blocking() bool { return f != nil && f() }
