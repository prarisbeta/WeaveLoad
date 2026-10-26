package waf

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/security"
)

// Rule names for detections coming from the WAF; they are listed next to
// the log-derived rules in security/types.go.
const (
	RuleBlock   = security.RuleWAFBlock
	RuleAnomaly = security.RuleWAFAnomaly
)

// window is how long matches from one client are folded into one event.
const window = 10 * time.Minute

// Limits keep one hostile client from making an event (or a tick) huge.
const (
	maxLineBytes    = 64 << 10
	maxLinesPerPoll = 20000
	maxSamples      = 3
	maxRuleIDs      = 12
	maxURILen       = 200
	// blockedBurst is how many "anomaly score exceeded" verdicts in one
	// window make a client critical rather than high.
	blockedBurst = 10
	// anomalyHigh is how many attack-rule matches without a verdict still
	// make an event high rather than medium.
	anomalyHigh = 20
)

// matchRecord is the "match" object coraza-spoa logs for each matched rule
// when log_format is json.
type matchRecord struct {
	Client   string   `json:"client"`
	RuleID   int      `json:"rule_id"`
	Msg      string   `json:"msg"`
	Severity string   `json:"severity"`
	Tags     []string `json:"tags"`
	URI      string   `json:"uri"`
	UniqueID string   `json:"unique_id"`
	Phase    string   `json:"phase"`
}

type logLine struct {
	Time  string       `json:"time"`
	Match *matchRecord `json:"match"`
}

// Rule ID ranges of the OWASP Core Rule Set that matter here.
func isVerdict(id int) bool { return id == 949110 || id == 959100 } // inbound / outbound anomaly score exceeded

// isAttack is true for the CRS attack-signature ranges. 949xxx, 959xxx and
// 980xxx are scoring and correlation plumbing, and local rules (100000 to
// 189999) are the operator's own tuning, so none of those count as attacks.
func isAttack(id int) bool {
	return id >= 911000 && id < 949000 || id >= 950000 && id < 959000 || id >= 960000 && id < 980000
}

// mitre maps the CRS attack tags to ATT&CK techniques.
var mitre = map[string]string{
	"attack-sqli":               "T1190",
	"attack-xss":                "T1059.007",
	"attack-rce":                "T1190",
	"attack-injection-php":      "T1190",
	"attack-injection-generic":  "T1190",
	"attack-lfi":                "T1083",
	"attack-rfi":                "T1105",
	"attack-scanner":            "T1595",
	"attack-reputation-scanner": "T1595",
	"attack-protocol":           "T1190",
	"attack-fixation":           "T1539",
	"attack-disclosure":         "T1213",
}

// hits accumulates one client's matches within one window.
type hits struct {
	first, last time.Time
	attacks     int
	verdicts    int
	rules       map[int]int
	classes     map[string]bool
	mitre       map[string]bool
	uris        []string
	txs         []string
	msgs        []string
}

// Collector turns the agent's JSON log into security detections.
type Collector struct {
	// Tail yields new log lines; usually a haproxylog.Tailer on the agent's
	// log file.
	Tail interface{ ReadNewRaw() ([]string, error) }

	state map[string]*hits // fingerprint -> running totals
	subj  map[string]string
}

// Poll reads new log lines and returns one detection for every client whose
// totals changed. Running totals are carried across calls, which is what
// the event store expects (it replaces counts with the latest value).
func (c *Collector) Poll(now time.Time) []security.Detection {
	if c == nil || c.Tail == nil {
		return nil
	}
	lines, err := c.Tail.ReadNewRaw()
	if err != nil || len(lines) == 0 {
		return c.prune(now, nil)
	}
	if len(lines) > maxLinesPerPoll {
		lines = lines[:maxLinesPerPoll]
	}
	if c.state == nil {
		c.state, c.subj = map[string]*hits{}, map[string]string{}
	}
	touched := map[string]bool{}
	for _, raw := range lines {
		if len(raw) > maxLineBytes || !strings.Contains(raw, `"match"`) {
			continue
		}
		var ll logLine
		if json.Unmarshal([]byte(raw), &ll) != nil || ll.Match == nil {
			continue
		}
		m := ll.Match
		ip, ok := clientIP(m.Client)
		if !ok || !(isAttack(m.RuleID) || isVerdict(m.RuleID)) {
			continue
		}
		at := now
		if t, err := time.Parse(time.RFC3339Nano, ll.Time); err == nil {
			at = t
		}
		fp := fmt.Sprintf("waf|%s|%d", ip, at.Truncate(window).Unix())
		h := c.state[fp]
		if h == nil {
			h = &hits{first: at, rules: map[int]int{}, classes: map[string]bool{}, mitre: map[string]bool{}}
			c.state[fp], c.subj[fp] = h, ip
		}
		if at.Before(h.first) {
			h.first = at
		}
		if at.After(h.last) {
			h.last = at
		}
		if isVerdict(m.RuleID) {
			h.verdicts++
		} else {
			h.attacks++
		}
		if len(h.rules) < maxRuleIDs || h.rules[m.RuleID] > 0 {
			h.rules[m.RuleID]++
		}
		for _, tag := range m.Tags {
			if t, ok := mitre[tag]; ok {
				h.mitre[t] = true
				h.classes[strings.TrimPrefix(tag, "attack-")] = true
			}
		}
		if len(h.uris) < maxSamples && m.URI != "" {
			h.uris = append(h.uris, trunc(m.URI, maxURILen))
		}
		if len(h.txs) < maxSamples && m.UniqueID != "" {
			h.txs = append(h.txs, m.UniqueID)
		}
		if len(h.msgs) < maxSamples && m.Msg != "" && !isVerdict(m.RuleID) {
			h.msgs = append(h.msgs, trunc(m.Msg, maxURILen))
		}
		touched[fp] = true
	}
	return c.prune(now, touched)
}

// prune drops windows that ended long ago and returns detections for the
// touched ones.
func (c *Collector) prune(now time.Time, touched map[string]bool) []security.Detection {
	var out []security.Detection
	fps := make([]string, 0, len(touched))
	for fp := range touched {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	for _, fp := range fps {
		out = append(out, detection(fp, c.subj[fp], c.state[fp]))
	}
	for fp, h := range c.state {
		if now.Sub(h.last) > 2*window {
			delete(c.state, fp)
			delete(c.subj, fp)
		}
	}
	return out
}

func detection(fp, ip string, h *hits) security.Detection {
	rule, sev, count := RuleAnomaly, security.SeverityMedium, h.attacks
	if h.verdicts > 0 {
		rule, sev, count = RuleBlock, security.SeverityHigh, h.verdicts
		if h.verdicts >= blockedBurst {
			sev = security.SeverityCritical
		}
	} else if h.attacks >= anomalyHigh {
		sev = security.SeverityHigh
	}
	ids := make([]int, 0, len(h.rules))
	for id := range h.rules {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	return security.Detection{
		Rule: rule, Severity: sev, SubjectType: security.SubjectIP, Subject: ip,
		FirstSeen: h.first, LastSeen: h.last, Count: count,
		Fingerprint: strings.Replace(fp, "waf|", string(rule)+"|", 1),
		Evidence: map[string]any{
			"source":         "waf",
			"attack_matches": h.attacks,
			"verdicts":       h.verdicts,
			"rule_ids":       ids,
			"classes":        sortedKeys(h.classes),
			"mitre":          sortedKeys(h.mitre),
			"messages":       h.msgs,
			"sample_uris":    h.uris,
			"transactions":   h.txs,
		},
	}
}

func clientIP(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return haproxylog.CanonicalIP(a.String()), true
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
