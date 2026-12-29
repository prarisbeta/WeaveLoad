package haproxylog

import (
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func logLine(at string) string {
	return `1.2.3.4:5 [` + at + `] https_in~ pool/s1 0/0/0/1/1 200 10 - - --NI 1/1/0/0/0 0/0 {a.id} "GET / HTTP/1.1"` + "\n"
}

func writeLog(t *testing.T, path, content string, gz bool) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !gz {
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
		return
	}
	w := gzip.NewWriter(f)
	if _, err := w.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveOrder(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "haproxy.log")
	writeLog(t, active, logLine("05/Dec/2026:10:00:00.000"), false)
	writeLog(t, active+".1", logLine("04/Dec/2026:10:00:00.000"), false)
	writeLog(t, active+".2.gz", logLine("03/Dec/2026:10:00:00.000"), true)
	writeLog(t, active+"-20261201.gz", logLine("01/Dec/2026:10:00:00.000"), true)
	writeLog(t, filepath.Join(dir, "other.log"), logLine("02/Dec/2026:10:00:00.000"), false)

	files, err := Archive(active)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		names = append(names, filepath.Base(f.Path))
	}
	want := []string{"haproxy.log-20261201.gz", "haproxy.log.2.gz", "haproxy.log.1", "haproxy.log"}
	if len(names) != len(want) {
		t.Fatalf("files = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("files = %v, want %v", names, want)
		}
	}
}

func TestScanArchiveSkipsCorruptGzip(t *testing.T) {
	active := filepath.Join(t.TempDir(), "haproxy.log")
	writeLog(t, active, logLine("05/Dec/2026:10:00:00.000"), false)
	writeLog(t, active+".2.gz", "not gzip at all", false)
	files, err := Archive(active)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	skipped, err := ScanArchive(context.Background(), files, time.Time{}, time.Time{}, func(Line) error { n++; return nil })
	if err != nil || n != 1 || len(skipped) != 1 || skipped[0].Skipped == "" {
		t.Fatalf("n=%d skipped=%+v err=%v", n, skipped, err)
	}
}

func TestScanArchiveRange(t *testing.T) {
	active := filepath.Join(t.TempDir(), "haproxy.log")
	writeLog(t, active, logLine("01/Dec/2026:10:00:00.000")+logLine("02/Dec/2026:10:00:00.000")+logLine("03/Dec/2026:10:00:00.000"), false)
	files, _ := Archive(active)
	since := time.Date(2026, 12, 2, 0, 0, 0, 0, time.Local)
	until := time.Date(2026, 12, 3, 0, 0, 0, 0, time.Local)
	var days []int
	_, err := ScanArchive(context.Background(), files, since, until, func(l Line) error { days = append(days, l.Time.Day()); return nil })
	if err != nil || len(days) != 1 || days[0] != 2 {
		t.Fatalf("days=%v err=%v", days, err)
	}
}

func TestScanArchiveStops(t *testing.T) {
	active := filepath.Join(t.TempDir(), "haproxy.log")
	writeLog(t, active, logLine("01/Dec/2026:10:00:00.000")+logLine("01/Dec/2026:10:00:01.000"), false)
	files, _ := Archive(active)
	stop := errors.New("stop")
	n := 0
	_, err := ScanArchive(context.Background(), files, time.Time{}, time.Time{}, func(Line) error { n++; return stop })
	if !errors.Is(err, stop) || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = ScanArchive(ctx, files, time.Time{}, time.Time{}, func(Line) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestAcceptTimeMillis(t *testing.T) {
	got := AcceptTimeMillis(logLine("26/Sep/2026:08:21:10.602"))
	if got.Nanosecond() != 602e6 || got.Second() != 10 {
		t.Fatalf("got %v", got)
	}
}
