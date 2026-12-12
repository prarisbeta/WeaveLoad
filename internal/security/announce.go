package security

import (
	"fmt"
	"log"
	"time"

	"haproxy-gui/internal/actionlink"
	"haproxy-gui/internal/notify"
	"haproxy-gui/internal/store"
)

// announce tells the operator about a block the policy engine just decided
// on. An automatic block gets a revert link, a proposal gets an approve link.
// Anything else (shadow, refused) is not announced.
func (r *Runner) announce(rec store.PolicyAction, d Detection) {
	if r.Notifier == nil || rec.ID == 0 {
		return
	}
	var kind, action string
	var ttl time.Duration
	switch rec.Status {
	case "executed":
		kind = actionlink.KindRevert
		action = fmt.Sprintf("diblokir otomatis selama %d menit", rec.TTLSeconds/60)
		ttl = time.Hour
	case "pending":
		kind = actionlink.KindApprove
		action = "usulan menunggu keputusan"
		ttl = 6 * time.Hour
	default:
		return
	}
	link := ""
	if r.Links != nil && r.PublicURL != "" {
		token, err := r.Links.Issue(kind, fmt.Sprint(rec.ID), ttl)
		if err != nil {
			log.Printf("security: action link for policy %d: %v", rec.ID, err)
		} else {
			link = r.PublicURL + "/a/" + token
		}
	}
	subjects := 1
	if d.SubjectType == SubjectCluster && d.Count > 0 {
		subjects = d.Count
	}
	r.Notifier.Notify(notify.Notice{
		Severity: string(d.Severity),
		Title:    fmt.Sprintf("%s %s", d.Rule, d.Subject),
		At:       d.LastSeen,
		Frontend: d.Frontend,
		Host:     d.Host,
		Pool:     d.Pool,
		Kind:     string(d.Rule),
		Subjects: subjects,
		Action:   action,
		Link:     link,
	})
}
