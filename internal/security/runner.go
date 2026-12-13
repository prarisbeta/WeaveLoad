package security

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"haproxy-gui/internal/actionlink"
	"haproxy-gui/internal/anomaly"
	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/notify"
	"haproxy-gui/internal/policy"
	"haproxy-gui/internal/redisping"
	"haproxy-gui/internal/security/cluster"
	"haproxy-gui/internal/security/crawler"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/threatintel"
)

// Store is the persistence the Runner needs — satisfied by *store.Store,
// narrowed here so the runner can be tested against a fake.
type Store interface {
	UpsertSecurityEvent(store.SecurityEvent) (id int64, created bool, err error)
	UpsertIPRisk(store.IPRisk) error
	GetIPRisk(ip string) (store.IPRisk, error)
	ListSecurityEvents(store.SecurityFilter) ([]store.SecurityEvent, int, error)
}

// maxLinesPerTick caps how many new log lines one Tick processes, so a
// sudden backlog (the process was down a while, or the log grew very fast)
// doesn't block a tick indefinitely. Any remainder is picked up on the next
// tick, since the Tailer's offset only advances past what was consumed.
const maxLinesPerTick = 50000

// Runner drives the Engine from a live access log on a periodic Tick,
// persisting detections and risk scores and optionally publishing a
// snapshot to Redis for other systems to read.
type Runner struct {
	Store  Store
	Engine *Engine
	Tailer *haproxylog.Tailer

	// RedisOpts, when non-nil, returns the options to use for publishing
	// the security:{ip} snapshot, and whether Redis is configured at all.
	// A nil RedisOpts (or a false second return) disables publishing —
	// the engine and persistence work the same either way.
	RedisOpts func() (redisping.Options, bool)

	// Policy, when set, receives block requests for critical threat-intel
	// detections. The detector only observes; whether anything happens is the
	// Policy Engine's decision.
	Policy Submitter

	// Notifier, when set, hears about new detections. Unused when Signals
	// is set, which notifies on its own.
	Notifier Notifier

	// Sources add detections that do not come from the HAProxy access log,
	// such as the WAF's own log. They are polled every Tick.
	Sources []Source

	// Signals, when set, is told about every persisted event (with its ID),
	// so high and critical detections become linked alerts.
	Signals Signaller

	// Anomaly, when set, learns each backend's normal traffic per hour of the
	// week and records deviations.
	Anomaly *anomaly.Tracker

	// Intel, when set, enriches every IP that trips a detector with feed
	// and reputation data; a listed IP also gets a known_bad_ip detection.
	Intel IntelLookup

	// Whitelist, when set, lists IPs and ranges the detectors ignore.
	Whitelist *Whitelist
	// Allowlist, when set, is the file HAProxy enforces as its allowlist.
	// Detectors ignore its IPs just as they ignore Whitelist ones.
	Allowlist *FileAllowlist

	// Cluster, when set, groups IPs that trip detectors while sharing a client
	// fingerprint, a network or an ASN, and raises cluster_attack for each
	// group. Geo, when set, supplies the ASN.
	Cluster *cluster.Aggregator
	Geo     GeoLookup

	// Crawlers, when set, verifies requests that claim an AI crawler
	// User-Agent and raises fake_crawler for the ones it cannot back.
	Crawlers *crawler.Verifier

	// Links, when set, lets a notice carry a one-click revert or approve link.
	// PublicURL is the address operators reach the gateway on; without it no
	// links are added.
	Links     *actionlink.Links
	PublicURL string

	// Now defaults to time.Now; overridable for tests.
	Now func() time.Time

	lastDecay time.Time
}

// decayInterval is how often scores are recomputed for IPs that are still
// marked at risk but have produced no new events.
const decayInterval = time.Hour

// riskLister is the optional Store capability DecayRisks needs.
type riskLister interface {
	ListTopRisk(n int) ([]store.IPRisk, error)
}

// DecayRisks recomputes the score of every IP still marked at risk. A score
// only changes when an IP produces new events, so without this an IP whose
// detections have aged out would stay flagged (and keep its Redis snapshot)
// for good. It returns how many IPs it re-scored.
func (r *Runner) DecayRisks(now time.Time) int {
	l, ok := r.Store.(riskLister)
	if !ok {
		return 0
	}
	risks, err := l.ListTopRisk(500)
	if err != nil {
		log.Printf("security: list risks to decay: %v", err)
		return 0
	}
	n := 0
	for _, risk := range risks {
		if risk.State == string(RiskNormal) {
			continue
		}
		r.rescore(risk.IP, now, risk.LastSeen)
		n++
	}
	return n
}

func (r *Runner) maybeDecay(now time.Time) {
	if !r.lastDecay.IsZero() && now.Sub(r.lastDecay) < decayInterval {
		return
	}
	r.lastDecay = now
	r.DecayRisks(now)
}

// Submitter is the slice of *policy.Engine the Runner uses.
type Submitter interface {
	Submit(policy.Action) (store.PolicyAction, policy.Decision, error)
}

// Tick reads whatever new log lines are available, runs them through the
// Engine, persists any resulting Detections and updated risk scores, and —
// if Redis is configured — publishes a snapshot for at-risk IPs. It's
// best-effort: a Redis publish failure is logged, not returned, so a
// flaky Redis never stops detection or persistence.
func (r *Runner) Tick() error {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	t := now()
	r.maybeDecay(t)

	extra := r.pollSources(t)

	lines, err := r.Tailer.ReadNew()
	if err != nil {
		r.finishSources(extra, t)
		return fmt.Errorf("read new log lines: %w", err)
	}
	if len(lines) > maxLinesPerTick {
		log.Printf("security: %d new log lines this tick, processing only the first %d; remainder follows next tick", len(lines), maxLinesPerTick)
		lines = lines[:maxLinesPerTick]
	}
	// Even with no new lines the tracker must run: a quiet period is exactly
	// when the previous 5-minute bucket closes and a traffic collapse shows.
	r.runAnomaly(lines, t)
	if len(lines) == 0 {
		r.finishSources(extra, t)
		return nil
	}

	detections := r.dropWhitelisted(r.Engine.Ingest(lines, t))
	detections = append(detections, r.trackClusters(detections, t)...)
	detections = append(detections, r.checkCrawlers(lines, t)...)
	touchedIPs := map[string]bool{}
	eventIDs := map[string]int64{} // fingerprint -> event id, for policy links
	for _, d := range detections {
		id, ok := r.persist(d)
		if !ok {
			continue
		}
		eventIDs[d.Fingerprint] = id
		if d.SubjectType == SubjectIP {
			touchedIPs[d.Subject] = true
		}
	}

	scores := map[string]float64{}
	for ip := range touchedIPs {
		r.checkIntel(ip, t, false)
		scores[ip] = r.updateRisk(ip, t)
		// The live reputation lookup spends a rate-limited API quota, so it
		// is reserved for IPs the local detectors already distrust.
		if scores[ip] >= liveLookupScore && r.checkIntel(ip, t, true) {
			scores[ip] = r.updateRisk(ip, t)
		}
	}
	r.proposeBlocks(detections, scores, eventIDs)
	r.finishSources(extra, t)
	return nil
}

// Source yields detections found outside the access log.
type Source interface {
	Poll(now time.Time) []Detection
}

func (r *Runner) pollSources(now time.Time) []Detection {
	var out []Detection
	for _, s := range r.Sources {
		out = append(out, s.Poll(now)...)
	}
	return out
}

// finishSources persists detections from external sources, rescoring each
// IP once, and offers WAF verdicts to the Policy Engine.
func (r *Runner) finishSources(dets []Detection, now time.Time) {
	dets = r.dropWhitelisted(dets)
	if len(dets) == 0 {
		return
	}
	eventIDs := map[string]int64{}
	scores := map[string]float64{}
	for _, d := range dets {
		id, ok := r.persist(d)
		if !ok {
			continue
		}
		eventIDs[d.Fingerprint] = id
		if d.SubjectType == SubjectIP {
			scores[d.Subject] = 0
		}
	}
	for ip := range scores {
		scores[ip] = r.updateRisk(ip, now)
	}
	r.proposeBlocks(dets, scores, eventIDs)
}

// Signaller hears about every persisted security event.
type Signaller interface {
	SecurityEvent(store.SecurityEvent)
}

// persist stores d and passes the stored event on: to Signals when set,
// otherwise to the Notifier for a new event. It reports the event id and
// whether the write succeeded.
func (r *Runner) persist(d Detection) (int64, bool) {
	ev := toStoreEvent(d)
	id, created, err := r.Store.UpsertSecurityEvent(ev)
	if err != nil {
		log.Printf("security: persist %s for %s: %v", d.Rule, d.Subject, err)
		return 0, false
	}
	ev.ID = id
	switch {
	case r.Signals != nil:
		r.Signals.SecurityEvent(ev)
	case created:
		r.notifyDetection(d)
	}
	return id, true
}

// runAnomaly feeds the seasonal-baseline tracker and records what it finds as
// traffic_anomaly events on the affected backend.
func (r *Runner) runAnomaly(lines []haproxylog.Line, now time.Time) {
	if r.Anomaly == nil {
		return
	}
	for _, a := range r.Anomaly.Ingest(lines, now) {
		sev := SeverityMedium
		if a.Severity == "high" {
			sev = SeverityHigh
		}
		d := Detection{
			Rule: RuleTrafficAnomaly, Severity: sev, SubjectType: SubjectBackend, Subject: a.Backend, Pool: a.Backend,
			FirstSeen: a.Bucket, LastSeen: a.Bucket.Add(anomaly.BucketSize), Count: int(a.Observed),
			Fingerprint: a.Fingerprint(),
			Evidence: map[string]any{
				"metric": string(a.Metric), "direction": a.Direction,
				"observed": a.Observed, "expected": a.Expected, "z_score": a.Z,
			},
		}
		r.persist(d)
	}
}

// Notifier is the slice of *notify.Notifier the Runner uses.
type Notifier interface {
	Notify(notify.Notice)
}

// notifyDetection queues a message for a newly created detection; the
// Notifier itself drops anything below its severity threshold.
func (r *Runner) notifyDetection(d Detection) {
	if r.Notifier == nil {
		return
	}
	detail, _ := json.Marshal(d.Evidence)
	r.Notifier.Notify(notify.Notice{
		Severity: string(d.Severity),
		Title:    fmt.Sprintf("%s %s", d.Rule, d.Subject),
		Detail:   string(detail),
		At:       d.LastSeen,
	})
}

// IntelLookup is the slice of *threatintel.Service the Runner uses.
type IntelLookup interface {
	Lookup(ctx context.Context, ip string, live bool) threatintel.Result
}

const (
	// liveLookupScore is the risk score at which an IP is worth a live
	// reputation lookup.
	liveLookupScore = 35
	// abuseDetectionScore is the AbuseIPDB confidence at which an IP counts
	// as a known-bad source.
	abuseDetectionScore = 75
)

// checkIntel looks ip up in the threat-intelligence feeds (or, when live,
// at AbuseIPDB) and records a known_bad_ip detection if it is listed. It
// reports whether it recorded one.
func (r *Runner) checkIntel(ip string, now time.Time, live bool) bool {
	if r.Intel == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := r.Intel.Lookup(ctx, ip, live)

	evidence := map[string]any{}
	switch {
	case res.Listed():
		evidence["feeds"] = res.Feeds
	case res.AbuseScore >= abuseDetectionScore:
		evidence["abuse_confidence"], evidence["reports"] = res.AbuseScore, res.Reports
	default:
		return false
	}
	if res.Country != "" {
		evidence["country"] = res.Country
	}
	if res.ISP != "" {
		evidence["isp"] = res.ISP
	}
	d := Detection{
		Rule: RuleKnownBadIP, Severity: SeverityHigh, SubjectType: SubjectIP, Subject: ip,
		FirstSeen: now, LastSeen: now, Count: 1, Evidence: evidence,
		Fingerprint: fmt.Sprintf("%s|%s|%s", RuleKnownBadIP, ip, now.UTC().Format("20060102")),
	}
	if r.Engine != nil { // say which frontend, host and pool the IP was hitting
		r.Engine.Meta(ip).stamp(&d)
	}
	_, ok := r.persist(d)
	return ok
}

// autoBlockScore is the risk score an IP must reach before a critical CTI
// detection asks the Policy Engine to block it.
const autoBlockScore = 60

// ruleActions turns a detection from an automatic rule (trap_hit,
// fake_crawler, cluster_attack) into block actions. The Source is
// "rule:<name>", which the policy engine matches against AutoRules. A
// cluster is blocked only as CIDR (net, /24 or /48) or member by member
// (fp); ASN clusters are never blocked.
func ruleActions(d Detection, eventIDs map[string]int64) []policy.Action {
	evidence, _ := json.Marshal(d.Evidence)
	base := func(target, reason string, conf float64) policy.Action {
		return policy.Action{
			Type: policy.BlockIP, Target: target, Reason: reason, Evidence: string(evidence),
			Source: "rule:" + string(d.Rule), Confidence: conf, EventID: eventIDs[d.Fingerprint],
		}
	}
	switch {
	case d.Rule == RuleTrapHit && d.SubjectType == SubjectIP:
		return []policy.Action{base(d.Subject, fmt.Sprintf("requested a trap path (%d hits)", d.Count), 0.95)}
	case d.Rule == RuleFakeCrawler && d.SubjectType == SubjectIP:
		return []policy.Action{base(d.Subject, "claims an AI crawler it cannot prove", 0.9)}
	case d.Rule == RuleClusterAttack && d.SubjectType == SubjectCluster:
		if blockable, _ := d.Evidence["blockable"].(bool); !blockable {
			return nil
		}
		kind, _ := d.Evidence["kind"].(string)
		switch kind {
		case "net":
			return []policy.Action{base(strings.TrimPrefix(d.Subject, "net:"),
				fmt.Sprintf("%d clients in one network act alike", d.Count), 0.85)}
		case "fp":
			members, _ := d.Evidence["members"].([]string)
			var out []policy.Action
			for _, ip := range members {
				out = append(out, base(ip, "client shares a fingerprint with a coordinated cluster", 0.85))
			}
			return out
		}
	}
	return nil
}

// proposeBlocks hands critical threat-intel detections to the Policy Engine.
// The engine, not this code, decides whether that means nothing (off),
// a logged "would block" (shadow), a queued proposal or an automatic block.
func (r *Runner) proposeBlocks(detections []Detection, scores map[string]float64, eventIDs map[string]int64) {
	if r.Policy == nil {
		return
	}
	for _, d := range detections {
		if acts := ruleActions(d, eventIDs); len(acts) > 0 {
			for _, a := range acts {
				rec, _, err := r.Policy.Submit(a)
				if err != nil {
					log.Printf("security: submit block for %s: %v", a.Target, err)
					continue
				}
				r.announce(rec, d)
			}
			continue
		}
		isCTI := d.Rule == RuleThreatIntel && d.Severity == SeverityCritical
		isWAF := d.Rule == RuleWAFBlock && (d.Severity == SeverityHigh || d.Severity == SeverityCritical)
		isHigh := (d.Severity == SeverityHigh || d.Severity == SeverityCritical) && d.Rule != RuleWAFBlock && d.Rule != RuleWAFAnomaly
		if d.SubjectType != SubjectIP || !(isCTI || isWAF || isHigh) {
			continue
		}
		// Threat-intel and WAF verdicts also need a risk score. Any other
		// high-severity IP detection is offered to the Policy Engine too, but
		// only ever as a proposal for a human: local heuristics can misjudge
		// legitimate traffic. WAF events keep their own rules above.
		if (isCTI || isWAF) && scores[d.Subject] < autoBlockScore {
			continue
		}
		evidence, _ := json.Marshal(d.Evidence)
		action := policy.Action{
			Type:       policy.BlockIP,
			Target:     d.Subject,
			Reason:     fmt.Sprintf("critical threat-intel detection (%d hits)", d.Count),
			Evidence:   string(evidence),
			Source:     "rule:cti_critical",
			Confidence: 0.9,
			EventID:    eventIDs[d.Fingerprint],
		}
		if !isCTI && !isWAF {
			action.Reason = fmt.Sprintf("%s severity %s (%d hits)", d.Rule, d.Severity, d.Count)
			action.Source, action.Confidence, action.MaxMode = "auto:high_severity", 0.8, policy.ModePropose
		}
		if isWAF {
			// The WAF is new and may misjudge legitimate traffic, so its
			// verdicts can only ever be proposed to a human, whatever the
			// configured mode is.
			action.Reason = fmt.Sprintf("WAF blocked %d requests (anomaly score exceeded)", d.Count)
			action.Source, action.Confidence, action.MaxMode = "auto:waf", 0.7, policy.ModePropose
		}
		rec, _, err := r.Policy.Submit(action)
		if err != nil {
			log.Printf("security: submit block for %s: %v", d.Subject, err)
			continue
		}
		r.announce(rec, d)
	}
}

// updateRisk recomputes and stores ip's risk score and returns it (0 when the
// score could not be computed).
func (r *Runner) updateRisk(ip string, now time.Time) (score float64) {
	return r.rescore(ip, now, now)
}

// rescore is updateRisk with an explicit last-seen time: a decay pass must not
// make an IP look active just because its score was recomputed.
func (r *Runner) rescore(ip string, now, lastSeen time.Time) (score float64) {
	events, _, err := r.Store.ListSecurityEvents(store.SecurityFilter{
		Subject: ip,
		Since:   now.Add(-24 * time.Hour),
		Limit:   500,
	})
	if err != nil {
		log.Printf("security: list events for risk scoring %s: %v", ip, err)
		return
	}
	dets := make([]Detection, 0, len(events))
	for _, e := range events {
		dets = append(dets, Detection{Rule: Rule(e.Rule), Severity: Severity(e.Severity), LastSeen: e.LastSeen})
	}
	score = Score(dets, now)
	state := State(score)

	firstSeen := now
	if existing, err := r.Store.GetIPRisk(ip); err == nil {
		firstSeen = existing.FirstSeen
	}
	risk := store.IPRisk{
		IP: ip, Score: score, State: string(state),
		FirstSeen: firstSeen, LastSeen: lastSeen, Detections24h: len(dets),
	}
	if err := r.Store.UpsertIPRisk(risk); err != nil {
		log.Printf("security: persist risk for %s: %v", ip, err)
		return
	}

	if r.RedisOpts == nil {
		return
	}
	opts, ok := r.RedisOpts()
	if !ok {
		return
	}
	if state == RiskNormal {
		// Only IPs worth another system's attention are published, and one that
		// has calmed down must disappear again rather than linger until its TTL.
		if err := redisping.Del(opts, "security:"+ip); err != nil {
			log.Printf("security: release risk snapshot for %s: %v", ip, err)
		}
		return
	}
	payload, err := json.Marshal(map[string]any{
		"score": score, "state": state, "last_seen": lastSeen.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	if err := redisping.Set(opts, "security:"+ip, string(payload), 24*time.Hour); err != nil {
		log.Printf("security: publish risk snapshot for %s: %v", ip, err)
	}
	return score
}

func toStoreEvent(d Detection) store.SecurityEvent {
	return store.SecurityEvent{
		Fingerprint: d.Fingerprint,
		Rule:        string(d.Rule),
		Severity:    string(d.Severity),
		SubjectType: string(d.SubjectType),
		Subject:     d.Subject,
		Pool:        d.Pool,
		FirstSeen:   d.FirstSeen,
		LastSeen:    d.LastSeen,
		Count:       d.Count,
		Evidence:    d.Evidence,
	}
}
