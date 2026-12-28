package sysinfo

import "testing"

func TestHistory(t *testing.T) {
	h := NewHistory(testSampler(t, statSnapshot1, meminfoFixture, ""), 60)
	if err := h.Sample(); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.Points(); len(got) != 0 || !ok {
		t.Fatalf("first sample has no CPU baseline: %d points, ok=%v", len(got), ok)
	}
	for range 61 {
		if err := h.Sample(); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := h.Points(); len(got) != 60 || got[0].Mem <= 0 {
		t.Fatalf("points = %d", len(got))
	}
}

func TestHistory_Unreadable(t *testing.T) {
	s := testSampler(t, "", "", "")
	s.statPath, s.meminfoPath = "no-such-stat", "no-such-meminfo"
	h := NewHistory(s, 60)
	if h.Sample() == nil {
		t.Fatal("want an error")
	}
	if got, ok := h.Points(); len(got) != 0 || ok {
		t.Fatalf("unreadable: %d points, ok=%v", len(got), ok)
	}
}
