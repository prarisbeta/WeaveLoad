package timemachine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/security"
)

func logLine(sec int, ip, pool, server string, status int, host string) string {
	return fmt.Sprintf(`%s:5 [01/Dec/2026:10:00:%02d.000] https_in~ %s/%s 0/0/0/1/1 %d 10 - - --NI 1/1/0/0/0 0/0 {%s} "GET / HTTP/1.1"`,
		ip, sec, pool, server, status, host)
}

func newRunner(t *testing.T, lines ...string) *Runner {
	t.Helper()
	path := filepath.Join(t.TempDir(), "haproxy.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Runner{LogPath: path, Facts: facts{}}
}

func tenRequests() []string {
	var out []string
	for i := 0; i < 10; i++ {
		out = append(out, logLine(i, "192.0.2.1", "web", "s1", 200, "a.id"))
	}
	return out
}

func wait(t *testing.T, r *Runner, id string) Job {
	t.Helper()
	for i := 0; i < 500; i++ {
		if j, _ := r.Get(id); j.State != StateRunning {
			return j
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return Job{}
}

func run(t *testing.T, r *Runner, s Spec) Job {
	t.Helper()
	id, err := r.Start(s)
	if err != nil {
		t.Fatal(err)
	}
	return wait(t, r, id)
}

var rate = Spec{Kind: KindRate, Pool: "web", RPS: 4}

func TestJobDone(t *testing.T) {
	lines := append(tenRequests(), logLine(1, "192.0.2.9", "other", "s1", 200, "a.id"))
	j := run(t, newRunner(t, lines...), rate)
	if j.State != StateDone || j.Report.Assessed != 10 || j.Report.Refused != 5 || len(j.Report.Compare) != 3 {
		t.Fatalf("%+v %+v", j, j.Report)
	}
	if c := j.Report.Compare; c[0].RPS != 2 || c[1].Refused != 5 || c[2].RPS != 8 || c[2].Refused != 1 {
		t.Fatalf("%+v", c)
	}
	if j.Report.Accuracy != nil {
		t.Fatal("no active rule, no accuracy")
	}
}

func TestJobAccuracy(t *testing.T) {
	lines := append(tenRequests(), logLine(11, "192.0.2.1", "web", "<NOSRV>", 429, "a.id"))
	s := rate
	s.ActiveRPS = 4
	j := run(t, newRunner(t, lines...), s)
	if a := j.Report.Accuracy; a == nil || a.Logged != 1 || a.Matched != 1 {
		t.Fatalf("%+v", j.Report.Accuracy)
	}
}

func TestJobHostMapExcluded(t *testing.T) {
	r := newRunner(t, append(tenRequests(), logLine(1, "192.0.2.2", "web", "s1", 200, "Wait.ID:443"))...)
	r.HostMap = func() map[string]bool { return map[string]bool{"wait.id": true} }
	if j := run(t, r, rate); j.Report.Assessed != 10 {
		t.Fatalf("%+v", j.Report)
	}
}

func TestJobEmptyPool(t *testing.T) {
	s := rate
	s.Pool = "nothing"
	if j := run(t, newRunner(t, tenRequests()...), s); j.State != StateDone || j.Report.Assessed != 0 {
		t.Fatalf("%+v", j)
	}
}

func TestJobTooLarge(t *testing.T) {
	r := newRunner(t, tenRequests()...)
	r.MaxRequests = 3
	if j := run(t, r, rate); j.State != StateFailed || !strings.Contains(j.Err, "rentang lebih pendek") {
		t.Fatalf("%+v", j)
	}
}

func TestJobBusyAndCancel(t *testing.T) {
	r := newRunner(t, tenRequests()...)
	release := make(chan struct{})
	r.HostMap = func() map[string]bool { <-release; return nil }
	id, err := r.Start(rate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(rate); !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v", err)
	}
	r.Cancel(id)
	close(release)
	if j := wait(t, r, id); j.State != StateCancelled || j.Report != nil {
		t.Fatalf("%+v", j)
	}
}

func TestJobKeepsFive(t *testing.T) {
	r := newRunner(t, tenRequests()...)
	var last string
	for i := 0; i < 7; i++ {
		last = run(t, r, rate).ID
	}
	list := r.List()
	if len(list) != 5 || list[0].ID != last {
		t.Fatalf("%d %v", len(list), list)
	}
}

func TestJobDetect(t *testing.T) {
	var lines []string
	for i := 0; i < 5; i++ {
		lines = append(lines, strings.Replace(logLine(i, "192.0.2.1", "web", "s1", 401, "a.id"), "GET / ", "POST /login ", 1))
	}
	r := newRunner(t, lines...)
	s := Spec{Kind: KindDetect, Thresholds: security.DefaultThresholds(),
		Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local), Until: time.Date(2026, 12, 2, 0, 0, 0, 0, time.Local)}
	if j := run(t, r, s); j.State != StateDone || len(j.Report.Detections) != 0 {
		t.Fatalf("default: %+v %+v", j, j.Report)
	}
	s.Thresholds.BruteForceThreshold = 3
	j := run(t, r, s)
	if d := j.Report.Detections; len(d) != 1 || d[0].Subject != "192.0.2.1" || j.Report.Assessed != 5 {
		t.Fatalf("lowered: %+v", j.Report)
	}
}

func TestJobDetectOneDay(t *testing.T) {
	r := newRunner(t, tenRequests()...)
	s := Spec{Kind: KindDetect, Thresholds: security.DefaultThresholds(),
		Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local), Until: time.Date(2026, 12, 3, 0, 0, 0, 0, time.Local)}
	if j := run(t, r, s); j.State != StateFailed || !strings.Contains(j.Err, "satu hari") {
		t.Fatalf("%+v", j)
	}
}
