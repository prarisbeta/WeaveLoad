package haproxylog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeniedCounts(t *testing.T) {
	now := time.Now()
	stamp := func(d time.Duration) string { return now.Add(d).Format("02/Jan/2006:15:04:05.000") }
	line := func(ip string, d time.Duration, backend, status string) string {
		return "Nov 29 10:00:00 h haproxy[1]: " + ip + ":1234 [" + stamp(d) + "] https_in~ " + backend +
			" 0/0/0/0/0 " + status + " 10 - - ---- 1/1/0/0/0 0/0 \"GET / HTTP/1.1\"\n"
	}
	log := line("::ffff:6.6.6.6", -time.Hour, "https_in/<NOSRV>", "403") + // denied, mapped form
		line("6.6.6.6", -2*time.Hour, "https_in/<NOSRV>", "403") + // denied, plain
		line("6.6.6.6", -48*time.Hour, "https_in/<NOSRV>", "403") + // too old
		line("6.6.6.6", -time.Minute, "https_x/node1", "403") + // 403 from the app, not HAProxy
		line("7.7.7.7", -time.Minute, "https_in/<NOSRV>", "403") + // not on the list
		line("6.6.6.6", -time.Minute, "https_in/<NOSRV>", "200") // wrong status
	p := filepath.Join(t.TempDir(), "haproxy.log")
	if err := os.WriteFile(p, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := DeniedCounts(p, 403, now.Add(-24*time.Hour), map[string]bool{"6.6.6.6": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["6.6.6.6"].Count != 2 {
		t.Fatalf("DeniedCounts = %+v, want 2 for 6.6.6.6 only", got)
	}
	if got["6.6.6.6"].Last.Before(now.Add(-90 * time.Minute)) {
		t.Errorf("Last = %v, want the newest of the two (about an hour ago)", got["6.6.6.6"].Last)
	}
}
