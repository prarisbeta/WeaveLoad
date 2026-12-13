package web

import (
	"testing"

	"haproxy-gui/internal/haproxycfg"
)

func TestSummarizePools_CountsStates(t *testing.T) {
	pools := []poolView{
		{Pool: haproxycfg.Pool{Name: "a"}, LiveStatus: "UP", Down: 0},
		{Pool: haproxycfg.Pool{Name: "b", Disabled: true}, LiveStatus: "UP"},
		{Pool: haproxycfg.Pool{Name: "c"}, LiveStatus: "DOWN", Down: 2},
		{Pool: haproxycfg.Pool{Name: "d", RateLimit: &haproxycfg.RateLimit{RPS: 20}}, LiveStatus: "UP", Down: 1},
	}
	got := summarizePools(pools)
	want := poolsSummary{Total: 4, Active: 3, Disabled: 1, Unhealthy: 3, RateLimited: 1}
	if got != want {
		t.Fatalf("summarizePools = %+v, want %+v", got, want)
	}
}

func TestSummarizePools_Empty(t *testing.T) {
	if got := summarizePools(nil); got != (poolsSummary{}) {
		t.Fatalf("summarizePools(nil) = %+v, want zero", got)
	}
}
