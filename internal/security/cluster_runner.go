package security

import (
	"fmt"
	"time"

	"haproxy-gui/internal/geoip"
	"haproxy-gui/internal/security/cluster"
)

// GeoLookup is the slice of *geoip.Locator the Runner uses to put an ASN on
// each client.
type GeoLookup interface {
	Lookup(ip string) geoip.Info
}

// trackClusters feeds this tick's per-IP detections to the aggregator and
// persists a cluster_attack event for every group of IPs acting alike. It
// returns the events it raised.
func (r *Runner) trackClusters(dets []Detection, now time.Time) []Detection {
	if r.Cluster == nil {
		return nil
	}
	for _, d := range dets {
		if d.SubjectType != SubjectIP {
			continue
		}
		m := cluster.Member{
			IP: d.Subject, Frontend: d.Frontend, Host: d.Host,
			Fingerprint: r.Engine.Meta(d.Subject).Fingerprint,
			Severity:    string(d.Severity), Requests: d.Count, At: now,
			CTICritical: d.Rule == RuleThreatIntel && d.Severity == SeverityCritical,
		}
		if r.Geo != nil {
			info := r.Geo.Lookup(d.Subject)
			m.ASN, m.ASOrg, m.Country = int(info.ASN), info.ASOrg, info.Country
		}
		r.Cluster.Add(m)
	}
	var out []Detection
	for _, g := range r.Cluster.Groups(now) {
		out = append(out, clusterDetection(g, now))
	}
	return out
}

func clusterDetection(g cluster.Group, now time.Time) Detection {
	sev := SeverityHigh
	if g.Critical {
		sev = SeverityCritical
	}
	ips := make([]string, 0, len(g.Members))
	for _, m := range g.Members {
		ips = append(ips, m.IP)
	}
	d := Detection{
		Rule: RuleClusterAttack, Severity: sev, SubjectType: SubjectCluster, Subject: g.Key,
		FirstSeen: now, LastSeen: now, Count: g.Total,
		Evidence: map[string]any{
			"kind": g.Kind, "total": g.Total, "members": ips, "frontends": g.Frontends,
			"hosts": g.Hosts, "requests": g.Requests, "as_org": g.ASOrg, "blockable": g.Blockable,
		},
		Fingerprint: fmt.Sprintf("%s|%s|%s", RuleClusterAttack, g.Key, now.UTC().Format("20060102")),
	}
	if len(g.Frontends) > 0 {
		d.Frontend = g.Frontends[0]
	}
	if len(g.Hosts) > 0 {
		d.Host = g.Hosts[0]
	}
	return d
}
