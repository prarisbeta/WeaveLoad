package haproxylog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const benchLine = `Dec 30 16:00:00 localhost haproxy[123]: 1.2.3.4:5 [30/Dec/2026:16:00:00.123] http_in~ http_web/node1 0/0/1/23/35 200 1234 - - ---- 10/9/1/1/0 0/0 {www.example.com|Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36|id-ID|abc} gui=-/- "GET /assets/app.js?v=1 HTTP/1.1"`

func BenchmarkParseLine(b *testing.B) {
	for i := 0; i < b.N; i++ {
		parseLine(benchLine)
	}
}

// A day's log read the way the dashboard chart and the queue job read it.
func BenchmarkReadDay(b *testing.B) {
	path := filepath.Join(b.TempDir(), "haproxy.log")
	if err := os.WriteFile(path, []byte(strings.Repeat(benchLine+"\n", 100000)), 0o600); err != nil {
		b.Fatal(err)
	}
	day := time.Date(2026, 12, 30, 0, 0, 0, 0, time.Local)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Read(path, Filter{Date: day, Limit: 5000}); err != nil {
			b.Fatal(err)
		}
	}
}

// The blocked tab: a day's log where many lines carry the status, few from a
// listed address.
func BenchmarkDeniedCounts(b *testing.B) {
	path := filepath.Join(b.TempDir(), "haproxy.log")
	line := strings.Replace(benchLine, " 200 1234 ", " 403 1234 ", 1)
	if err := os.WriteFile(path, []byte(strings.Repeat(line+"\n", 100000)), 0o600); err != nil {
		b.Fatal(err)
	}
	ips := map[string]bool{"203.0.113.9": true}
	for i := 0; i < b.N; i++ {
		if _, err := DeniedCounts(path, 403, time.Time{}, ips); err != nil {
			b.Fatal(err)
		}
	}
}
