package web

import (
	"testing"

	"haproxy-gui/internal/store"
)

func TestNodeTiles_CountsHealth(t *testing.T) {
	nodes := []nodeView{
		{Up: 2, Total: 2},
		{Up: 1, Total: 3},
		{Up: 0, Total: 1},
	}
	got := nodeTiles(nodes)
	if got.Total != 3 || got.Healthy != 1 || got.Degraded != 1 || got.Down != 1 {
		t.Fatalf("got %+v, want Total=3 Healthy=1 Degraded=1 Down=1", got)
	}
}

func TestAuditTiles_CountsDistinctActorsAndActions(t *testing.T) {
	entries := []store.AuditEntry{
		{UserEmail: "a@x", Action: "login"},
		{UserEmail: "a@x", Action: "pool.update"},
		{UserEmail: "b@x", Action: "login"},
	}
	got := auditTiles(entries)
	if got.Entries != 3 || got.Actors != 2 || got.Actions != 2 {
		t.Fatalf("got %+v, want Entries=3 Actors=2 Actions=2", got)
	}
}
