package traffic

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var winNow = time.Date(2026, 9, 25, 12, 0, 30, 0, time.Local)

func logLine(at time.Time, host, path string, status int) string {
	return fmt.Sprintf(`Sep 25 09:00:00 lb haproxy[1]: 10.0.0.2:2222 [%s] http_in http_a/n1 0/0/0/5/6 %d 200 - - ---- 1/1/0/0/0 0/0 {%s} "GET %s HTTP/1.1"`,
		at.Format("02/Jan/2006:15:04:05.000"), status, host, path)
}

func writeLog(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "haproxy.log")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func hourQuery(host string) WindowQuery {
	return WindowQuery{Now: winNow, Window: time.Hour, Step: time.Minute, Host: host}
}

func TestScanWindow_TotalsAndHost(t *testing.T) {
	p := writeLog(t,
		logLine(winNow.Add(-2*time.Hour), "a.id", "/old", 200),
		logLine(winNow.Add(-10*time.Minute), "A.id:443", "/x", 500),
		logLine(winNow.Add(-5*time.Minute), "b.id", "/y", 200),
		"haproxy[1]: Proxy started.", "garbage")
	st, err := ScanWindow(p, hourQuery(""))
	if err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, b := range st.Buckets {
		sum += b.Requests
	}
	if st.Summary.TotalRequests != 2 || sum != 2 || st.Summary.Total5xx != 1 || len(st.Buckets) != 60 {
		t.Fatalf("total=%d sum=%d 5xx=%d buckets=%d", st.Summary.TotalRequests, sum, st.Summary.Total5xx, len(st.Buckets))
	}
	if st, _ = ScanWindow(p, hourQuery("a.id")); st.Summary.TotalRequests != 1 {
		t.Fatalf("host filter total = %d", st.Summary.TotalRequests)
	}
}

func TestScanWindow_DataFrom(t *testing.T) {
	at := winNow.Add(-10 * time.Minute)
	p := writeLog(t, logLine(at, "a.id", "/", 200))
	st, err := ScanWindow(p, WindowQuery{Now: winNow, Window: 24 * time.Hour, Step: 15 * time.Minute})
	if err != nil || !st.DataFrom.Equal(at) {
		t.Fatalf("DataFrom = %v, %v; want %v", st.DataFrom, err, at)
	}
}

func TestScanWindow_Missing(t *testing.T) {
	if _, err := ScanWindow(filepath.Join(t.TempDir(), "none"), hourQuery("")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestScanWindow_Cap(t *testing.T) {
	lines := make([]string, 10001)
	for i := range lines {
		lines[i] = logLine(winNow.Add(-time.Minute), "a.id", fmt.Sprintf("/p%d", i), 200)
	}
	st, err := ScanWindow(writeLog(t, lines...), hourQuery(""))
	if err != nil || !st.Approx || st.Summary.TotalRequests != 10001 {
		t.Fatalf("approx=%v total=%d err=%v", st.Approx, st.Summary.TotalRequests, err)
	}
}

func TestWindowCache(t *testing.T) {
	line := logLine(winNow.Add(-time.Minute), "a.id", "/", 200)
	p := writeLog(t, line)
	var c WindowCache
	first, _ := c.Get(p, hourQuery(""))
	if err := os.WriteFile(p, []byte(line+"\n"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := hourQuery("")
	q.Now = winNow.Add(10 * time.Second)
	if again, _ := c.Get(p, q); again.Summary.TotalRequests != first.Summary.TotalRequests {
		t.Fatalf("within TTL: %d", again.Summary.TotalRequests)
	}
	q.Now = winNow.Add(31 * time.Second)
	if again, _ := c.Get(p, q); again.Summary.TotalRequests != 2 {
		t.Fatalf("after TTL: %d", again.Summary.TotalRequests)
	}
}

func TestScanWindow_LatencyIgnoresRequestsWithoutResponse(t *testing.T) {
	denied := strings.Replace(logLine(winNow.Add(-time.Minute), "a.id", "/", 403), "0/0/0/5/6", "-1/-1/-1/-1/1", 1)
	st, err := ScanWindow(writeLog(t, logLine(winNow.Add(-time.Minute), "a.id", "/", 200), denied, denied), hourQuery(""))
	if err != nil || st.Summary.AvgLatencyMs != 5 {
		t.Fatalf("avg = %v, %v", st.Summary.AvgLatencyMs, err)
	}
}
