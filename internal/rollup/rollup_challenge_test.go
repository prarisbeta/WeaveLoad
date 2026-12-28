package rollup

import (
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

func TestCollectChallengeOutcomes(t *testing.T) {
	c, db, log := setup(t)
	write(t, log, line("http_in", "gui=challenge/- ", "10.0.0.1", "/a")+line("http_in", "gui=challengelog/- ", "10.0.0.2", "/b"))
	drain(t, c)
	got, err := db.Counts(store.RollupQuery{From: at.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	outcome := map[string]string{}
	for _, r := range got {
		outcome[r.Layer] = r.Outcome
	}
	if outcome["challenge"] != "denied" || outcome["challengelog"] != "logged" {
		t.Errorf("outcomes = %v", outcome)
	}
}
