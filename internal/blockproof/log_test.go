package blockproof

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogEvidence(t *testing.T) {
	const ip = "203.0.113.9"
	cases := []struct {
		name           string
		provenFor, ago time.Duration
		status         string
	}{
		{"served after the proof", 10 * time.Minute, 5 * time.Minute, Leak},
		{"served just as it was blocked", 10 * time.Minute, 10*time.Minute - 3*time.Second, Proven},
		{"older than the window", 3 * time.Hour, 61 * time.Minute, Proven},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, ip)
			got := record(b)
			b.one(t, ip)
			since := *b.db[ip].ProvenSince
			b.clock = since.Add(c.provenFor)
			at := b.clock.Add(-c.ago).In(time.Local)
			b.LogPath = filepath.Join(t.TempDir(), "haproxy.log")
			line := "Dec 23 10:00:00 h haproxy[1]: " + ip + ":1234 [" + at.Format("02/Jan/2006:15:04:05.000") +
				`] https_in~ web/node01 0/0/1/1/2 200 100 - - ---- 1/1/0/0/0 0/0 {oms.example.id} "GET /secret HTTP/1.1"` + "\n"
			if err := os.WriteFile(b.LogPath, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			b.round(t, 10)
			p := b.db[ip]
			if p.Status != c.status || p.ProvenSince == nil || !p.ProvenSince.Equal(since) {
				t.Fatalf("proof = %+v", p)
			}
			if c.status != Leak {
				return
			}
			for _, want := range []string{at.Format("15:04:05"), "oms.example.id", "/secret"} {
				if !strings.Contains(p.Detail, want) {
					t.Errorf("detail %q lacks %q", p.Detail, want)
				}
			}
			b.round(t, 10)
			if len(*got) != 1 || b.db[ip].Status != Leak {
				t.Errorf("alerts = %+v, status = %s", *got, b.db[ip].Status)
			}
		})
	}
}

func TestLogEvidence_UnreadableLogKeepsTheTest(t *testing.T) {
	b := newBench(t, "203.0.113.9")
	b.LogPath = filepath.Join(t.TempDir(), "missing.log")
	if p := b.one(t, "203.0.113.9"); p.Status != Proven {
		t.Errorf("proof = %+v", p)
	}
}
