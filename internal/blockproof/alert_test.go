package blockproof

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// servesEveryone is a gateway whose blocklist rule does nothing.
func servesEveryone(context.Context, string, netip.Addr, netip.Addr) (int, error) { return 204, nil }

type alert struct{ rule, severity, subject, message string }

func record(b *bench) *[]alert {
	var got []alert
	b.Raise = func(rule, severity, subject, message string) {
		got = append(got, alert{rule, severity, subject, message})
	}
	return &got
}

func TestAlert_OncePerTransition(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	got := record(b)
	leak := func(on bool) { // listed, but HAProxy serves it anyway
		b.Send = b.gw.send
		if on {
			b.Send = servesEveryone
		}
		b.round(t, 10)
	}
	leak(true)
	leak(true)
	if len(*got) != 1 {
		t.Fatalf("alerts after two leaking rounds = %+v", *got)
	}
	a := (*got)[0]
	if a.rule != "block:leak" || a.severity != "critical" || a.subject != "203.0.113.9" || !strings.Contains(a.message, "203.0.113.9") {
		t.Errorf("alert = %+v", a)
	}
	restarted := &Prover{Config: b.Config, Targets: b.Targets, ACL: b.gw, Store: b.db, Frontends: fronts,
		Blocklist: b.Blocklist, Allowlist: b.Allowlist, Send: servesEveryone, Raise: b.Raise}
	if _, err := restarted.Round(context.Background(), 10); err != nil || len(*got) != 1 {
		t.Errorf("a new prover repeated the alert: %v, %+v", err, *got)
	}
	leak(false)
	leak(true)
	if len(*got) != 2 {
		t.Errorf("alerts after proven then leak = %+v", *got)
	}
}

func TestAlert_UnknownIsSilent(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	got := record(b)
	b.round(t, 10)
	b.gw.down = true
	b.round(t, 10)
	b.gw.down = false
	b.round(t, 10)
	if len(*got) != 0 {
		t.Errorf("alerts = %+v", *got)
	}
}

func TestAlert_ManyLeaksAreOne(t *testing.T) {
	for n, want := range map[int]int{5: 5, 6: 1} {
		var ips []string
		for i := range n {
			ips = append(ips, fmt.Sprintf("203.0.113.%d", i+1))
		}
		b := newBench(t, ips...)
		got := record(b)
		b.Send = servesEveryone
		b.round(t, 50)
		if len(*got) != want {
			t.Fatalf("%d leaks raised %d alerts, want %d", n, len(*got), want)
		}
		if n == 6 && !strings.Contains((*got)[0].message, "6 target") {
			t.Errorf("message = %q", (*got)[0].message)
		}
	}
}

func TestChanged_NeverBlocks(t *testing.T) {
	b := newBench(t)
	start := time.Now()
	for range 1000 {
		b.Changed("203.0.113.9", true)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("1000 calls took %s", d)
	}
}

func TestChanged_RemovedForgets(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	b.one(t, "203.0.113.9")
	b.Changed("203.0.113.9", false)
	b.drain(context.Background(), <-b.queue())
	if _, ok := b.db["203.0.113.9"]; ok {
		t.Error("proof kept for a target that left the blocklist")
	}
}

func TestRun_TestsAnAddedTarget(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	probed := make(chan struct{}, 100)
	b.Send = servesEveryone
	b.Raise = func(string, string, string, string) { probed <- struct{}{} }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.Run(ctx, time.Hour) }()
	b.Changed("203.0.113.9", true)
	select {
	case <-probed:
	case <-time.After(2 * time.Second):
		t.Error("the added target was not tested")
	}
	cancel()
	<-done
	if b.db["203.0.113.9"].Status != Leak {
		t.Errorf("stored = %+v", b.db["203.0.113.9"])
	}
}
