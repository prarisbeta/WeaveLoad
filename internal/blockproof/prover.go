package blockproof

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

// roundTimeout bounds one round; targets it does not reach go first next time.
const roundTimeout = 5 * time.Minute

// testTimeout bounds a single test, the wait for its turn included.
const testTimeout = 20 * time.Second

var (
	// controlIP is a documentation address nobody has a reason to block. If it
	// is refused, the refusals say nothing about the blocklist.
	controlIP = netip.MustParseAddr("192.0.2.1")
	// cloudflareIP stands in for the Cloudflare edge.
	cloudflareIP = cloudflare[0].Addr().Next()
)

// Store keeps the verdicts; *store.Store satisfies it.
type Store interface {
	UpsertBlockProof(store.BlockProof) error
	ListBlockProofs() (map[string]store.BlockProof, error)
	DeleteBlockProof(target string) error
	KeepBlockProofs(targets []string) error
}

// Prover tests blocklist targets against the running HAProxy and stores what
// it finds. It only reads: no test changes a rule or a list.
type Prover struct {
	Config    func() (string, error)   // active haproxy.cfg
	Targets   func() ([]string, error) // blocklist entries, comments removed
	Frontends []string
	ACL       interface {
		MatchACL(aclFile, ip string) (bool, error)
	}
	Store                Store
	Blocklist, Allowlist string
	// Send defaults to the package's Send, Now to time.Now.
	Send func(ctx context.Context, socket string, src, cfIP netip.Addr) (int, error)
	Now  func() time.Time
	// LogPath, when set, is the HAProxy access log a proven block is checked against.
	LogPath string
	// Raise, when set, records an alert for a target that started leaking.
	Raise func(rule, severity, subject, message string)

	turn     chan struct{} // one test at a time
	turnOnce sync.Once
	once     sync.Once
	changes  chan change
}

// front is one public frontend, with the answers its control probes got.
type front struct {
	name       string
	state      haproxycfg.ProbeState
	direct, cf Answer
}

func (f front) usable() bool {
	return f.state.Blocklist && f.state.Probe && f.direct.Code == http.StatusNoContent && f.cf.Code == http.StatusNoContent
}

// TestOne tests one target now and stores the result.
func (p *Prover) TestOne(ctx context.Context, target string) (store.BlockProof, error) {
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	if err := p.lock(ctx); err != nil {
		return store.BlockProof{}, err
	}
	defer p.unlock()
	stored, err := p.Store.ListBlockProofs()
	if err != nil {
		return store.BlockProof{}, err
	}
	fronts, cfgErr := p.fronts(ctx)
	proof, err := p.test(ctx, fronts, cfgErr, target, stored)
	if err != nil {
		return store.BlockProof{}, err
	}
	proofs := []store.BlockProof{proof}
	leaks, err := p.save(proofs, stored)
	p.alert(leaks)
	return proofs[0], err
}

// Round tests up to limit targets, those tested longest ago first, and forgets
// targets that left the blocklist. It returns how many it tested.
func (p *Prover) Round(ctx context.Context, limit int) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, roundTimeout)
	defer cancel()
	if err := p.lock(ctx); err != nil {
		return 0, err
	}
	defer p.unlock()

	raw, err := p.Targets()
	if err != nil {
		return 0, fmt.Errorf("read blocklist: %w", err)
	}
	seen := map[string]bool{}
	var keys []string
	for _, r := range raw {
		if k := storeKey(r); !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if err := p.Store.KeepBlockProofs(keys); err != nil {
		return 0, err
	}
	stored, err := p.Store.ListBlockProofs()
	if err != nil {
		return 0, err
	}
	sort.SliceStable(keys, func(i, j int) bool {
		return stored[keys[i]].CheckedAt.Before(stored[keys[j]].CheckedAt)
	})
	if len(keys) > limit {
		keys = keys[:limit]
	}

	fronts, cfgErr := p.fronts(ctx)
	var proofs []store.BlockProof
	var testErr error
	for _, k := range keys {
		proof, err := p.test(ctx, fronts, cfgErr, k, stored)
		if err != nil {
			testErr = err
			break
		}
		proofs = append(proofs, proof)
	}
	// What was tested is kept even when the round was cut short.
	leaks, err := p.save(proofs, stored)
	p.alert(leaks)
	if testErr == nil {
		testErr = err
	}
	return len(proofs), testErr
}

// storeKey is Key, or the trimmed text for an entry that is not an address,
// so a broken line gets a row of its own that says so.
func storeKey(raw string) string {
	if k, err := Key(raw); err == nil {
		return k
	}
	return strings.TrimSpace(raw)
}

// fronts reads the config and sends the control probes. A frontend whose
// first control fails is not asked again.
func (p *Prover) fronts(ctx context.Context) ([]front, error) {
	content, err := p.Config()
	if err != nil {
		return nil, fmt.Errorf("konfigurasi HAProxy tidak bisa dibaca: %w", err)
	}
	states := haproxycfg.ProbeStates(content, p.Frontends)
	var out []front
	for _, name := range p.Frontends {
		state, exists := states[name]
		if !exists {
			continue
		}
		f := front{name: name, state: state}
		if state.Blocklist && state.Probe {
			f.direct = p.ask(ctx, name, controlIP, netip.Addr{})
			f.cf = f.direct
			if f.direct.Code == http.StatusNoContent {
				f.cf = p.ask(ctx, name, cloudflareIP, controlIP)
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func (p *Prover) ask(ctx context.Context, frontend string, src, cfIP netip.Addr) Answer {
	send := p.Send
	if send == nil {
		send = Send
	}
	code, err := send(ctx, haproxycfg.ProbeSocket(frontend), src, cfIP)
	return Answer{Code: code, Err: err}
}

// test judges one target; save stores the verdict. A cancelled test is no
// verdict.
func (p *Prover) test(ctx context.Context, fronts []front, cfgErr error, target string, stored map[string]store.BlockProof) (store.BlockProof, error) {
	var v Verdict
	addrs, err := Addrs(target)
	switch {
	case err != nil:
		v = Verdict{Unknown, err.Error()}
	case cfgErr != nil:
		v = Verdict{Unknown, cfgErr.Error()}
	default:
		v = p.judge(ctx, fronts, addrs)
	}
	if err := ctx.Err(); err != nil {
		return store.BlockProof{}, err
	}

	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	key := storeKey(target)
	proof := store.BlockProof{Target: key, Status: v.Status, Detail: v.Detail, CheckedAt: now()}
	switch v.Status {
	case Proven:
		if proof.ProvenSince = stored[key].ProvenSince; proof.ProvenSince == nil {
			at := proof.CheckedAt
			proof.ProvenSince = &at
		}
	case Unknown: // a reload interrupts tests, not blocks
		proof.ProvenSince = stored[key].ProvenSince
	}
	return proof, nil
}

func (p *Prover) judge(ctx context.Context, fronts []front, addrs []netip.Addr) Verdict {
	var all []Verdict
	for _, a := range addrs {
		inBlock, blockErr := p.ACL.MatchACL(p.Blocklist, a.String())
		inAllow, allowErr := p.ACL.MatchACL(p.Allowlist, a.String())
		if blockErr == nil {
			blockErr = allowErr
		}
		for _, f := range fronts {
			in := Input{
				Frontend: f.name, Addr: a, State: f.state, ControlDirect: f.direct, ControlCF: f.cf,
				InBlocklist: inBlock, InAllowlist: inAllow, MatchErr: blockErr,
			}
			if f.usable() {
				in.Direct = p.ask(ctx, f.name, a, netip.Addr{})
				in.CF = p.ask(ctx, f.name, cloudflareIP, a)
			} else { // Judge stops at the frontend's own problem
				in.Direct, in.CF = f.direct, f.cf
			}
			all = append(all, Judge(in))
		}
	}
	return Worst(all)
}

// lock waits for the prover's turn, or until ctx ends: a request must not hang
// behind a long round.
func (p *Prover) lock(ctx context.Context) error {
	p.turnOnce.Do(func() { p.turn = make(chan struct{}, 1) })
	select {
	case p.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("uji lain masih berjalan: %w", ctx.Err())
	}
}

func (p *Prover) unlock() { <-p.turn }
