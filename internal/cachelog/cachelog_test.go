package cachelog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func line(minute int, target, server, host string, bytes int) string {
	at := time.Date(2026, 12, 30, 10, minute, 0, 0, time.Local).Format("02/Jan/2006:15:04:05.000")
	method, path, _ := strings.Cut(target, " ")
	return "10.0.0.1:5000 [" + at + "] https_in~ https_oms/" + server + " 0/0/0/0/0 200 " +
		itoa(bytes) + " - - LR-- 2/1/0/0/0 0/0 {" + host + `} "` + method + " " + path + ` HTTP/1.1"`
}

func itoa(n int) string {
	b := []byte{}
	for ; n > 0 || len(b) == 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestSummarize(t *testing.T) {
	log := filepath.Join(t.TempDir(), "haproxy.log")
	lines := []string{
		line(0, "GET /old.css", "<CACHE>", "a.id", 10), // before since
		line(5, "GET /a.css", "node1", "a.id", 100),
		line(6, "GET /a.css?token=x", "<CACHE>", "a.id", 150),
		line(7, "GET /a.CSS?v=2", "<CACHE>", "a.id", 150),
		line(8, "GET /a.css", "<CACHE>", "B.id:443", 200),
		line(9, "POST /a.css", "node1", "a.id", 100),
		line(10, "GET /a.php", "node1", "a.id", 100),
		strings.Replace(line(11, "GET /a.css", "<CACHE>", "a.id", 100), "https_oms/", "other/", 1),
	}
	if err := os.WriteFile(log, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 12, 30, 10, 1, 0, 0, time.Local)
	if err := os.Chtimes(log, since.Add(time.Hour), since.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := Summarize(context.Background(), log, since, map[string][]string{"https_oms": {".css"}})
	if err != nil {
		t.Fatal(err)
	}
	p := got["https_oms"]
	if p.Requests != 4 || p.Hits != 3 || p.HitBytes != 500 || p.Truncated || len(got) != 1 {
		t.Fatalf("totals = %+v", p)
	}
	files := map[string]File{}
	for _, f := range p.Files {
		files[f.Host+" "+f.Path] = f
	}
	if len(files) != 3 {
		t.Fatalf("files = %+v", p.Files)
	}
	for k := range files {
		if strings.Contains(k, "?") {
			t.Errorf("query string kept: %q", k)
		}
	}
	a := files["a.id /a.css"]
	if a.Hits != 1 || a.Size != 150 || a.Ext != ".css" || a.Last.Minute() != 6 {
		t.Errorf("a.css = %+v", a)
	}
	if files["b.id /a.css"].Hits != 1 {
		t.Errorf("host not normalised: %+v", p.Files)
	}
}

func TestSummarize_SkipsFilesOlderThanSince(t *testing.T) {
	log := filepath.Join(t.TempDir(), "haproxy.log")
	now := time.Date(2026, 12, 30, 10, 30, 0, 0, time.Local)
	for path, mod := range map[string]time.Time{log: now, log + ".1": now.Add(-48 * time.Hour)} {
		if err := os.WriteFile(path, []byte(line(5, "GET /a.css", "<CACHE>", "a.id", 10)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Summarize(context.Background(), log, now.Add(-24*time.Hour), map[string][]string{"https_oms": {".css"}})
	if err != nil || got["https_oms"].Hits != 1 {
		t.Errorf("hits = %d, %v", got["https_oms"].Hits, err)
	}
}
