package notify

import (
	"strings"
	"testing"
	"time"
)

func TestDigest_ThreeLinesPerAttack(t *testing.T) {
	n := Notice{
		Severity: "critical", Title: "trap_hit 198.51.100.7", Frontend: "fe_web", Host: "app.example.test",
		Kind: "trap_hit", Action: "diblokir otomatis selama 30 menit", Link: "https://gw.example.test/a/TOKEN",
	}
	out := Digest("gw", []Notice{n}, 0)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// header, then three lines for the one notice
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want header + 3:\n%s", len(lines), out)
	}
	if !strings.HasPrefix(lines[1], "  [app.example.test] CRITICAL") || !strings.Contains(lines[1], "frontend fe_web") {
		t.Errorf("line 1 = %q", lines[1])
	}
	if !strings.Contains(lines[1], "CRITICAL") || !strings.Contains(lines[1], "frontend fe_web") || !strings.Contains(lines[1], "trap_hit") || !strings.Contains(lines[1], "1 IP") {
		t.Errorf("line 1 = %q", lines[1])
	}
	if !strings.Contains(lines[2], "Tindakan:") || !strings.Contains(lines[3], "Buka blokir: https://gw.example.test/a/TOKEN") {
		t.Errorf("lines 2-3 = %q / %q", lines[2], lines[3])
	}
}

func TestDigest_StripsMarkupAndTruncates(t *testing.T) {
	n := Notice{Severity: "high", Title: "<script>x</script>" + strings.Repeat("a", 300), Detail: "bad\x07‮line"}
	out := Digest("gw", []Notice{n}, 0)
	if strings.Contains(out, "<script>") || strings.ContainsRune(out, '‮') || strings.Contains(out, "\x07") {
		t.Errorf("hostile text survived: %q", out)
	}
	if len(out) > 1000 {
		t.Errorf("digest not bounded: %d bytes", len(out))
	}
}

func TestDailySummary_SentEvenWithoutAttacks(t *testing.T) {
	out := DailySummary("gw", time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC), SummaryStats{})
	if !strings.Contains(out, "Serangan 24 jam: 0") || !strings.Contains(out, "2026-12-12") {
		t.Errorf("summary = %q", out)
	}
}
