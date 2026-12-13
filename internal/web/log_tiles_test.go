package web

import (
	"testing"

	"haproxy-gui/internal/haproxylog"
)

func TestLogTiles_P95AndErrorRate(t *testing.T) {
	var lines []haproxylog.Line
	for i := 1; i <= 20; i++ {
		status := 200
		if i <= 2 {
			status = 503
		}
		lines = append(lines, haproxylog.Line{StatusCode: status, Tt: i * 10})
	}
	got := logTiles(lines)
	if got.Requests != 20 {
		t.Fatalf("Requests = %d, want 20", got.Requests)
	}
	if !got.HasP95 || got.P95Ms != 190 {
		t.Fatalf("P95 = %d (has %v), want 190", got.P95Ms, got.HasP95)
	}
	if !got.HasError || got.ErrorPct != 10 {
		t.Fatalf("ErrorPct = %v (has %v), want 10", got.ErrorPct, got.HasError)
	}
}

func TestLogTiles_EmptyOmitsValues(t *testing.T) {
	got := logTiles(nil)
	if got.Requests != 0 || got.HasP95 || got.HasError {
		t.Fatalf("logTiles(nil) = %+v, want no computed values", got)
	}
}

func TestLogTiles_NoTimingLeavesP95Out(t *testing.T) {
	lines := []haproxylog.Line{{StatusCode: 200, Tt: -1}, {StatusCode: 404, Tt: -1}}
	got := logTiles(lines)
	if got.HasP95 {
		t.Fatalf("P95 reported without timing data: %+v", got)
	}
	if !got.HasError || got.ErrorPct != 0 {
		// 404 is a client error, not a 5xx: rate is 0 but still computable.
		t.Fatalf("ErrorPct = %v (has %v), want 0 computed", got.ErrorPct, got.HasError)
	}
}

func TestLogTiles_CountsClientErrors(t *testing.T) {
	lines := []haproxylog.Line{{StatusCode: 200}, {StatusCode: 404}, {StatusCode: 499}, {StatusCode: 503}, {StatusCode: 0}}
	got := logTiles(lines)
	if got.Client4xx != 2 {
		t.Fatalf("Client4xx = %d, want 2", got.Client4xx)
	}
}
