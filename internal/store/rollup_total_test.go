package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRollupTotal(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	at := time.Unix(1_800_000_000, 0)
	if n, err := s.Total(RollupQuery{From: at}); err != nil || n != 0 {
		t.Fatalf("empty total = %d, %v", n, err)
	}
	err = s.SaveRollup(RollupBatch{Counts: []RollupCount{
		{Bucket: at, Site: "a.id", Outcome: "passed", N: 5},
		{Bucket: at, Site: "a.id", Layer: "geo", Outcome: "denied", N: 2},
		{Bucket: at, Site: "b.id", Outcome: "passed", N: 9},
	}}, RollupState{FileID: "1"})
	if err != nil {
		t.Fatal(err)
	}
	for q, want := range map[RollupQuery]int{{From: at}: 16, {From: at, Site: "a.id"}: 7, {From: at, Outcome: "denied"}: 2} {
		if n, err := s.Total(q); err != nil || n != want {
			t.Errorf("Total(%+v) = %d, %v; want %d", q, n, err, want)
		}
	}
}
