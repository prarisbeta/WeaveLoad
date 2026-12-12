package web

import (
	"testing"

	"haproxy-gui/internal/store"
)

func TestRecentAlerts_CapsAtLimitKeepingOrder(t *testing.T) {
	var alerts []store.Alert
	for _, m := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		alerts = append(alerts, store.Alert{Message: m})
	}
	got := recentAlerts(attention{Alerts: alerts}, 5)
	if len(got) != 5 {
		t.Fatalf("len = %d, want 5", len(got))
	}
	for i, want := range []string{"a", "b", "c", "d", "e"} {
		if got[i].Message != want {
			t.Errorf("got[%d] = %q, want %q", i, got[i].Message, want)
		}
	}
}

func TestRecentAlerts_FewerThanLimit(t *testing.T) {
	got := recentAlerts(attention{Alerts: []store.Alert{{Message: "x"}}}, 5)
	if len(got) != 1 || got[0].Message != "x" {
		t.Fatalf("got %+v, want one alert x", got)
	}
}

func TestRecentAlerts_None(t *testing.T) {
	if got := recentAlerts(attention{}, 5); len(got) != 0 {
		t.Fatalf("got %d, want 0", len(got))
	}
}
