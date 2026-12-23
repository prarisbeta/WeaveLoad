package blockproof

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"haproxy-gui/internal/store"
)

const (
	// alertRule names the alert for a listed address that is still served.
	alertRule = "block:leak"
	// separateAlerts is how many new leaks are reported one by one; more than
	// that in one pass become a single alert.
	separateAlerts = 5
	// queueSize is how many blocklist changes wait for Run. When it is full a
	// change is dropped and the next round picks the target up.
	queueSize = 256
	// firstRound leaves HAProxy time to come up after a boot.
	firstRound = 30 * time.Second
	// roundSize is how many targets one scheduled round tests.
	roundSize = 200
)

type change struct {
	target string
	added  bool
}

func (p *Prover) queue() chan change {
	p.once.Do(func() { p.changes = make(chan change, queueSize) })
	return p.changes
}

// Changed tells the prover a target joined or left the blocklist. It never
// waits, so it is safe to call from the code that applies a block.
func (p *Prover) Changed(target string, added bool) {
	select {
	case p.queue() <- change{target, added}:
	default:
	}
}

// Run tests the blocklist on a schedule and each change as it arrives, until
// ctx is cancelled.
func (p *Prover) Run(ctx context.Context, every time.Duration) {
	timer := time.NewTimer(firstRound)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-p.queue():
			p.drain(ctx, c)
		case <-timer.C:
			if _, err := p.Round(ctx, roundSize); err != nil && ctx.Err() == nil {
				log.Printf("block test: %v", err)
			}
			timer.Reset(every)
		}
	}
}

// drain handles first and every change already waiting, so a bulk block
// raises one alert instead of one per address.
func (p *Prover) drain(ctx context.Context, first change) {
	ctx, cancel := context.WithTimeout(ctx, roundTimeout)
	defer cancel()
	if err := p.lock(ctx); err != nil {
		return
	}
	defer p.unlock()

	// Only the last change per target counts, and one that was lifted on the
	// way loses its old proof.
	added := map[string]bool{}
	var order []string
	lifted := map[string]bool{}
	for c, more := first, true; more; {
		key := storeKey(c.target)
		if _, seen := added[key]; !seen {
			order = append(order, key)
		}
		added[key] = c.added
		if !c.added {
			lifted[key] = true
		}
		select {
		case c = <-p.queue():
		default:
			more = false
		}
	}
	for key := range lifted {
		if err := p.Store.DeleteBlockProof(key); err != nil {
			log.Printf("block test: forget %s: %v", key, err)
		}
	}

	var proofs []store.BlockProof
	var stored map[string]store.BlockProof
	var fronts []front
	var cfgErr error
	for _, key := range order {
		if !added[key] {
			continue
		}
		if stored == nil {
			var err error
			if stored, err = p.Store.ListBlockProofs(); err != nil {
				log.Printf("block test: %v", err)
				return
			}
			fronts, cfgErr = p.fronts(ctx)
		}
		proof, err := p.test(ctx, fronts, cfgErr, key, stored)
		if err != nil {
			log.Printf("block test: %s: %v", key, err)
			break
		}
		proofs = append(proofs, proof)
	}
	leaks, err := p.save(proofs, stored)
	if err != nil {
		log.Printf("block test: %v", err)
	}
	p.alert(leaks)
}

// newLeak reports whether a target started leaking with this test. The stored
// verdict is what keeps a restart from repeating the alert.
func newLeak(proof store.BlockProof, before map[string]store.BlockProof) bool {
	return proof.Status == Leak && before[proof.Target].Status != Leak
}

func (p *Prover) alert(leaks []store.BlockProof) {
	if p.Raise == nil || len(leaks) == 0 {
		return
	}
	if len(leaks) <= separateAlerts {
		for _, l := range leaks {
			p.Raise(alertRule, "critical", l.Target, fmt.Sprintf("%s ada di blocklist tetapi masih dilayani: %s", l.Target, l.Detail))
		}
		return
	}
	var names []string
	for _, l := range leaks[:separateAlerts] {
		names = append(names, l.Target)
	}
	p.Raise(alertRule, "critical", "blocklist", fmt.Sprintf("%d target di blocklist masih dilayani, antara lain %s. Lihat halaman IP Diblok.", len(leaks), strings.Join(names, ", ")))
}
