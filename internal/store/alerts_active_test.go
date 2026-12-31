package store

import (
	"path/filepath"
	"testing"
)

func TestListActiveAlerts_NewestActiveOnlyUpToLimit(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var ids []int64
	for _, subject := range []string{"one", "two", "three", "four"} {
		a, err := s.CreateAlert("r", "high", subject, "m")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, a.ID)
	}
	if err := s.AckAlert(ids[2], "a@b"); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListActiveAlerts(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != ids[3] || got[1].ID != ids[1] {
		t.Fatalf("got %+v", got)
	}
	if n, err := s.CountActiveAlerts(); err != nil || n != 3 {
		t.Fatalf("count = %d, %v; want 3", n, err)
	}
}
