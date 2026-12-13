package web

import (
	"testing"
	"time"

	"haproxy-gui/internal/certs"
)

func TestCertTiles_CountsExpiryBuckets(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	list := []certs.Info{
		{FileName: "ok.pem", NotAfter: now.Add(90 * 24 * time.Hour)},
		{FileName: "soon.pem", NotAfter: now.Add(10 * 24 * time.Hour)},
		{FileName: "old.pem", NotAfter: now.Add(-time.Hour)},
		{FileName: "old2.pem", NotAfter: now.Add(-48 * time.Hour)},
	}
	got := certTiles(list, now)
	if got.Total != 4 || got.ExpiringSoon != 1 || got.Expired != 2 {
		t.Fatalf("got %+v, want Total=4 ExpiringSoon=1 Expired=2", got)
	}
}
