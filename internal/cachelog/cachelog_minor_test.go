package cachelog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Zero hits and "there is no log to read" are different answers.
func TestSummarize_NoLogIsError(t *testing.T) {
	_, err := Summarize(context.Background(), filepath.Join(t.TempDir(), "haproxy.log"), time.Now(), map[string][]string{"https_oms": {".css"}})
	if err == nil {
		t.Fatal("want an error")
	}
}

func TestSummarize_Scheme(t *testing.T) {
	log := filepath.Join(t.TempDir(), "haproxy.log")
	lines := []string{
		line(5, "GET /a.css", "<CACHE>", "a.id", 10),
		strings.Replace(line(6, "GET /b.css", "<CACHE>", "a.id", 10), "https_in~", "http_in", 1),
	}
	if err := os.WriteFile(log, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	if err := os.Chtimes(log, since.Add(time.Hour), since.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := Summarize(context.Background(), log, since, map[string][]string{"https_oms": {".css"}})
	if err != nil {
		t.Fatal(err)
	}
	tls := map[string]bool{}
	for _, f := range got["https_oms"].Files {
		tls[f.Path] = f.TLS
	}
	if !tls["/a.css"] || tls["/b.css"] {
		t.Errorf("tls = %v", tls)
	}
}
