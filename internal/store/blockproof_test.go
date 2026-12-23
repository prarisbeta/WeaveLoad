package store

import (
	"fmt"
	"testing"
	"time"
)

func TestBlockProofs_SaveReplaceDelete(t *testing.T) {
	s := newTestDB(t)
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	if err := s.UpsertBlockProof(BlockProof{Target: "1.2.3.4", Status: "proven", ProvenSince: &at, CheckedAt: at}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListBlockProofs()
	if p := got["1.2.3.4"]; err != nil || p.Status != "proven" || p.ProvenSince == nil || !p.ProvenSince.Equal(at) || !p.CheckedAt.Equal(at) {
		t.Fatalf("got %+v, %v", got, err)
	}
	later := at.Add(time.Hour)
	if err := s.UpsertBlockProof(BlockProof{Target: "1.2.3.4", Status: "leak", Detail: "why", CheckedAt: later}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ListBlockProofs()
	if p := got["1.2.3.4"]; len(got) != 1 || p.Status != "leak" || p.Detail != "why" || p.ProvenSince != nil || !p.CheckedAt.Equal(later) {
		t.Errorf("after replace: %+v", got)
	}
	if err := s.DeleteBlockProof("1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.ListBlockProofs(); len(got) != 0 {
		t.Errorf("after delete: %+v", got)
	}
}

func TestKeepBlockProofs(t *testing.T) {
	s := newTestDB(t)
	keep := make([]string, 1200)
	for i := range keep {
		keep[i] = fmt.Sprintf("10.0.%d.%d", i/250, i%250)
	}
	for _, target := range []string{keep[0], keep[1199], "9.9.9.9"} {
		if err := s.UpsertBlockProof(BlockProof{Target: target, Status: "proven", CheckedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.KeepBlockProofs(keep); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListBlockProofs(); len(got) != 2 || got["9.9.9.9"].Target != "" {
		t.Errorf("kept %+v", got)
	}
	if err := s.KeepBlockProofs(nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListBlockProofs(); len(got) != 0 {
		t.Errorf("an empty blocklist must leave no proofs, got %+v", got)
	}
}
