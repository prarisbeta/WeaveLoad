package web

import (
	"reflect"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

func TestEventTrend_BucketsPerHour(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 30, 0, 0, time.UTC)
	events := []store.SecurityEvent{
		{LastSeen: now},
		{LastSeen: now.Add(-10 * time.Minute)},
		{LastSeen: now.Add(-20 * time.Minute)},
		{LastSeen: now.Add(-2 * time.Hour)},
	}
	got := eventTrend(events, now, 4)
	want := []int{0, 1, 0, 3}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("eventTrend = %v, want %v", got, want)
	}
}

func TestEventTrend_IgnoresOutOfRange(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	events := []store.SecurityEvent{
		{LastSeen: now.Add(-30 * time.Hour)},
		{LastSeen: now.Add(time.Hour)},
	}
	got := eventTrend(events, now, 24)
	for i, n := range got {
		if n != 0 {
			t.Fatalf("bucket %d = %d, want 0 (got %v)", i, n, got)
		}
	}
}

func TestChartFromCounts_Empty(t *testing.T) {
	c := chartFromCounts([]int{0, 0, 0})
	if c.Points != "" || c.Total != 0 || c.Max != 0 {
		t.Fatalf("chartFromCounts(zeros) = %+v, want empty", c)
	}
}

func TestChartFromCounts_Points(t *testing.T) {
	c := chartFromCounts([]int{0, 4})
	if c.Total != 4 || c.Max != 4 || c.Points != "0,78 600,18" {
		t.Fatalf("chartFromCounts = %+v", c)
	}
}
