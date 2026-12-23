package blockproof

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeServed(t *testing.T, b *bench, ip string, at time.Time) {
	t.Helper()
	b.LogPath = filepath.Join(t.TempDir(), "haproxy.log")
	line := "Dec 23 10:00:00 h haproxy[1]: " + ip + ":1234 [" + at.In(time.Local).Format("02/Jan/2006:15:04:05.000") +
		`] https_in~ web/node01 0/0/1/1/2 200 100 - - ---- 1/1/0/0/0 0/0 {a.example} "GET / HTTP/1.1"` + "\n"
	if err := os.WriteFile(b.LogPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Clients the deny rule exempts are served on purpose, not leaked.
func TestLogEvidence_ExemptClientsAreNotLeaks(t *testing.T) {
	for _, c := range []struct{ name, listed, client string }{
		{"allowlisted inside a range", "203.0.113.0/24", "203.0.113.50"},
		{"cloudflare edge inside a range", "173.245.0.0/16", "173.245.48.50"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, c.listed)
			// the range's tested ends are refused
			for _, end := range mustAddrs(t, c.listed) {
				b.gw.blocked[end] = true
			}
			if c.client == "203.0.113.50" {
				b.gw.allowed[c.client] = true
			}
			first := b.one(t, c.listed)
			if first.Status != Proven {
				t.Fatalf("setup: %+v", first)
			}
			b.clock = b.clock.Add(10 * time.Minute)
			writeServed(t, b, c.client, b.clock.Add(-time.Minute))
			if p := b.one(t, c.listed); p.Status != first.Status {
				t.Errorf("status went %s -> %s (%s)", first.Status, p.Status, p.Detail)
			}
		})
	}
}

func mustAddrs(t *testing.T, target string) []string {
	t.Helper()
	as, err := Addrs(target)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range as {
		out = append(out, a.String())
	}
	return out
}

// An address unblocked while it waits to be tested is not a leak.
func TestRound_UnblockedDuringTheRound(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	got := record(b)
	reads := 0
	b.Targets = func() ([]string, error) {
		if reads++; reads == 1 {
			return []string{"203.0.113.9"}, nil
		}
		return nil, nil
	}
	b.Send = servesEveryone
	b.round(t, 10)
	if len(*got) != 0 || len(b.db) != 0 {
		t.Errorf("alerts = %+v, rows = %+v", *got, b.db)
	}
}

func TestDrain_AddThenRemoveRaisesNothing(t *testing.T) {
	b := newBench(t)
	got := record(b)
	b.Send = servesEveryone
	b.Changed("203.0.113.9", true)
	b.Changed("203.0.113.9", false)
	b.drain(context.Background(), <-b.queue())
	if len(*got) != 0 || len(b.db) != 0 {
		t.Errorf("alerts = %+v, rows = %+v", *got, b.db)
	}
}

// A block lifted and set again starts a new proof.
func TestDrain_ReblockForgetsTheOldProof(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	old := *b.one(t, "203.0.113.9").ProvenSince
	b.clock = b.clock.Add(time.Hour)
	b.Changed("203.0.113.9", false)
	b.Changed("203.0.113.9", true)
	b.drain(context.Background(), <-b.queue())
	if p := b.db["203.0.113.9"]; p.ProvenSince == nil || p.ProvenSince.Equal(old) {
		t.Errorf("proof = %+v", p)
	}
}

// A test that cannot get its turn gives up with the request.
func TestTestOne_GivesUpWhileAnotherRuns(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	if err := b.lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer b.unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := b.TestOne(ctx, "203.0.113.9"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("want an error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TestOne ignored its context")
	}
}
