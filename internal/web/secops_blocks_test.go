package web

import (
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

func TestActiveBlocks_KeepsLiveBlockIPOncePerIPAndUnmaps(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	in := []store.PolicyAction{
		{ID: 5, Type: "block_ip", Target: "::ffff:212.18.114.31", ExpiresAt: &future},
		{ID: 4, Type: "block_ip", Target: "212.18.114.31"},             // older duplicate of the same IP
		{ID: 3, Type: "block_ip", Target: "9.9.9.9", ExpiresAt: &past}, // expired
		{ID: 2, Type: "drain_server", Target: "pool/node1"},
		{ID: 1, Type: "block_ip", Target: "8.8.8.8"}, // no expiry: permanent
	}
	got := activeBlocks(in, now)
	if len(got) != 2 || got[0].ID != 5 || got[1].ID != 1 {
		t.Fatalf("activeBlocks = %+v, want IDs 5 and 1", got)
	}
}

func TestPickTab(t *testing.T) {
	if got := pickTab("blocked", attention{}); got != "blocked" {
		t.Errorf("explicit tab = %q", got)
	}
	if got := pickTab("bogus", attention{Alerts: []store.Alert{{}}}); got != "alerts" {
		t.Errorf("fallback = %q, want alerts", got)
	}
	if got := pickTab("", attention{}); got != "blocked" {
		t.Errorf("empty = %q, want blocked", got)
	}
}
