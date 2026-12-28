package rollup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

var at = time.Date(2026, time.September, 25, 9, 0, 0, 0, time.Local)

func line(frontend, mark, ip, path string) string {
	return fmt.Sprintf(`Sep 25 lb haproxy[1]: %s:2222 [25/Sep/2026:09:00:00.000] %s web/a 0/0/0/1/1 403 1 - - PR-- 1/1/0/0/0 0/0 {a.id} %s"GET %s HTTP/1.1"`+"\n", ip, frontend, mark, path)
}

func setup(t *testing.T) (*Collector, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	log := filepath.Join(dir, "haproxy.log")
	return &Collector{LogPath: log, Store: db, Frontends: []string{"http_in", "https_in"}}, db, log
}

func write(t *testing.T, path, body string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(body); err != nil {
		t.Fatal(err)
	}
}

func drain(t *testing.T, c *Collector) {
	t.Helper()
	for i := 0; i < 20; i++ {
		more, err := c.Tick()
		if err != nil {
			t.Fatal(err)
		}
		if !more {
			return
		}
	}
	t.Fatal("Tick never finished")
}

func total(t *testing.T, db *store.Store, q store.RollupQuery) (n int) {
	t.Helper()
	rows, err := db.Counts(q)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		n += r.N
	}
	return n
}

func TestTickReadsOnlyNewLines(t *testing.T) {
	c, db, log := setup(t)
	write(t, log, line("http_in", "gui=ip/- ", "10.0.0.1", "/a")+line("https_in~", "gui=-/- ", "10.0.0.2", "/b")+
		line("https_gui_in~", "", "10.0.0.3", "/gui"))
	drain(t, c)
	drain(t, c)
	if n := total(t, db, store.RollupQuery{}); n != 2 {
		t.Fatalf("total %d", n)
	}
	if n := total(t, db, store.RollupQuery{Outcome: "denied", Layer: "ip", Site: "a.id"}); n != 1 {
		t.Fatalf("denied %d", n)
	}
	events, err := db.Events(store.RollupQuery{}, 0)
	if err != nil || len(events) != 1 || events[0].IP != "10.0.0.1" || events[0].N != 1 {
		t.Fatalf("events %+v %v", events, err)
	}
	st, err := db.RollupState()
	if err != nil || !st.MarksSince.Equal(at) {
		t.Fatalf("marks since %v %v", st.MarksSince, err)
	}

	write(t, log, line("http_in", "gui=-/- ", "10.0.0.4", "/c"))
	again := &Collector{LogPath: log, Store: db, Frontends: c.Frontends} // a restart
	drain(t, again)
	if n := total(t, db, store.RollupQuery{}); n != 3 {
		t.Fatalf("after restart %d", n)
	}
}

func TestTickWaitsForAWholeLine(t *testing.T) {
	c, db, log := setup(t)
	second := line("http_in", "", "10.0.0.2", "/b")
	write(t, log, line("http_in", "", "10.0.0.1", "/a")+second[:40])
	drain(t, c)
	write(t, log, second[40:])
	drain(t, c)
	if n := total(t, db, store.RollupQuery{}); n != 2 {
		t.Fatalf("total %d", n)
	}
}

func TestTickFinishesTheRotatedFile(t *testing.T) {
	for _, suffix := range []string{".1", "-20260926"} {
		c, db, log := setup(t)
		write(t, log, line("http_in", "", "10.0.0.1", "/a"))
		drain(t, c)
		write(t, log, line("http_in", "", "10.0.0.2", "/b"))
		if err := os.Rename(log, log+suffix); err != nil {
			t.Fatal(err)
		}
		write(t, log, line("http_in", "", "10.0.0.3", "/c"))
		drain(t, c)
		if n := total(t, db, store.RollupQuery{}); n != 3 {
			t.Fatalf("%s: total %d", suffix, n)
		}
	}
}

func TestTickCapsTopValuesKeepingTotals(t *testing.T) {
	c, db, log := setup(t)
	body := ""
	for i := 0; i < 201; i++ {
		body += line("http_in", "gui=bot/- ", "10.0.0.1", fmt.Sprintf("/p%03d", i))
	}
	write(t, log, body)
	drain(t, c)
	top, err := db.Top("page", store.RollupQuery{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	sum, other := 0, 0
	for _, v := range top {
		sum += v.N
		if v.Value == store.RollupOther {
			other = v.N
		}
	}
	if len(top) != 201 || other != 1 || sum != 201 {
		t.Fatalf("values %d other %d sum %d", len(top), other, sum)
	}
}

func TestPruneRollups(t *testing.T) {
	c, db, log := setup(t)
	write(t, log, line("http_in", "gui=ip/- ", "10.0.0.1", "/a"))
	drain(t, c)
	if _, err := db.PruneRollups(at.Add(-time.Hour)); err != nil || total(t, db, store.RollupQuery{}) != 1 {
		t.Fatalf("young rows deleted: %v", err)
	}
	n, err := db.PruneRollups(at.Add(time.Hour))
	if err != nil || n == 0 || total(t, db, store.RollupQuery{}) != 0 {
		t.Fatalf("pruned %d %v", n, err)
	}
}

// A rotated log that ends mid-line must not hold the collector back.
func TestTickLeavesARotatedFileWithAHalfLine(t *testing.T) {
	c, db, log := setup(t)
	write(t, log, line("http_in", "", "10.0.0.1", "/a")+"Sep 25 lb haproxy[1]: 10.0")
	drain(t, c)
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, log, line("http_in", "", "10.0.0.2", "/b"))
	drain(t, c)
	if n := total(t, db, store.RollupQuery{}); n != 2 {
		t.Fatalf("total %d", n)
	}
}

func TestTickKeepsRefusedValuesAfterPassedTraffic(t *testing.T) {
	c, db, log := setup(t)
	body := ""
	for i := 0; i < 201; i++ {
		body += line("http_in", "gui=-/- ", fmt.Sprintf("10.1.%d.%d", i/100, i%100), "/")
	}
	write(t, log, body)
	drain(t, c)
	write(t, log, line("http_in", "gui=bot/- ", "203.0.113.9", "/x"))
	drain(t, c)
	top, err := db.Top("ip", store.RollupQuery{Outcome: "denied"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 || top[0].Value != "203.0.113.9" {
		t.Fatalf("top %+v", top)
	}
}

// Random Host headers must not push a real domain into "lainnya".
func TestTickKeepsKnownDomains(t *testing.T) {
	c, db, log := setup(t)
	c.Sites = func() ([]string, error) { return []string{"a.id"}, nil }
	body := ""
	for i := 0; i < 201; i++ {
		body += strings.Replace(line("http_in", "", "10.0.0.1", "/"), "{a.id}", fmt.Sprintf("{r%03d.test}", i), 1)
	}
	write(t, log, body)
	drain(t, c)
	write(t, log, line("http_in", "", "10.0.0.2", "/"))
	drain(t, c)
	if n := total(t, db, store.RollupQuery{Site: "a.id"}); n != 1 {
		t.Fatalf("a.id %d", n)
	}
}

func TestTickCountsGeoMarks(t *testing.T) {
	c, db, log := setup(t)
	write(t, log, line("http_in", "gui=geo/- ", "203.0.113.1", "/a")+line("http_in", "gui=geolog/- ", "203.0.113.2", "/b"))
	drain(t, c)
	q := store.RollupQuery{From: at.Add(-time.Hour)}
	rows, err := db.Counts(q)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Layer] = r.Outcome
	}
	if got["geo"] != "denied" || got["geolog"] != "logged" {
		t.Errorf("outcomes %v", got)
	}
}

func TestCollectBots(t *testing.T) {
	c, db, log := setup(t)
	bot := strings.Replace(line("http_in", "gui=botlog/- ", "10.0.0.1", "/a"), "{a.id}", "{a.id|Mozilla (like Gecko) gptBot/1.0}", 1)
	write(t, log, bot+line("http_in", "gui=-/- ", "10.0.0.2", "/b"))
	drain(t, c)
	q := store.RollupQuery{From: at.Add(-time.Hour)}
	got, err := db.Top("bot", q, 10)
	if err != nil || len(got) != 1 || got[0].Value != "GPTBot" || got[0].N != 1 {
		t.Errorf("Top(bot) = %+v, %v", got, err)
	}
	q.Outcome = "logged"
	if n := total(t, db, q); n != 1 {
		t.Errorf("botlog counted as logged = %d, want 1", n)
	}
}
