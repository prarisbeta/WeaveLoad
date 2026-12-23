package blockproof

import (
	"fmt"
	"log"
	"net/netip"
	"time"

	"haproxy-gui/internal/haproxylog"
	"haproxy-gui/internal/store"
)

const (
	// logWindow is how far back a served request still counts against a block.
	logWindow = time.Hour
	// logGrace skips requests already under way when the block took hold.
	logGrace = 5 * time.Second
	// guiFrontend is the GUI's own frontend, which the blocklist does not guard.
	guiFrontend = "https_gui_in"
)

// save checks the proven targets against the access log, stores every verdict
// and returns the targets that started leaking. The log is read once for all.
func (p *Prover) save(proofs []store.BlockProof, before map[string]store.BlockProof) ([]store.BlockProof, error) {
	p.checkLog(proofs)
	var leaks []store.BlockProof
	for _, proof := range proofs {
		if err := p.Store.UpsertBlockProof(proof); err != nil {
			return leaks, err
		}
		if newLeak(proof, before) {
			leaks = append(leaks, proof)
		}
	}
	return leaks, nil
}

// checkLog turns a proven verdict into a leak when the log shows the target
// was served anyway, for instance on a path the test does not take. Without a
// readable log the test's verdict stands.
func (p *Prover) checkLog(proofs []store.BlockProof) {
	if p.LogPath == "" {
		return
	}
	since := map[netip.Prefix]time.Time{}
	targets := map[netip.Prefix]int{}
	for i, proof := range proofs {
		if proof.Status != Proven || proof.ProvenSince == nil {
			continue
		}
		prefix, err := parseTarget(proof.Target)
		if err != nil {
			continue
		}
		cut := proof.ProvenSince.Add(logGrace)
		if oldest := proof.CheckedAt.Add(-logWindow); oldest.After(cut) {
			cut = oldest
		}
		since[prefix], targets[prefix] = cut, i
	}
	if len(since) == 0 {
		return
	}
	served, err := haproxylog.ServedSince(p.LogPath, since, guiFrontend)
	if err != nil {
		log.Printf("block test: access log: %v", err)
		return
	}
	for prefix, line := range served {
		proof := &proofs[targets[prefix]]
		proof.Status = Leak // ProvenSince stays: the test itself still passes
		proof.Detail = fmt.Sprintf("menurut log, masih dilayani pukul %s: %s%s", line.Time.Format("15:04:05"), line.Host, line.Path)
	}
}
