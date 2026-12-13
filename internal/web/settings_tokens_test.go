package web

import (
	"testing"

	"haproxy-gui/internal/store"
)

func TestActiveTokenCount_SkipsRevoked(t *testing.T) {
	got := activeTokenCount([]store.APIToken{{Revoked: false}, {Revoked: true}, {Revoked: false}})
	if got != 2 {
		t.Fatalf("activeTokenCount = %d, want 2", got)
	}
}

func TestActiveTokenCount_None(t *testing.T) {
	if got := activeTokenCount(nil); got != 0 {
		t.Fatalf("activeTokenCount(nil) = %d, want 0", got)
	}
}
