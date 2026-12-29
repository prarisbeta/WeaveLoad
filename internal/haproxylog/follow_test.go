package haproxylog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func followLine(path string) string {
	return `192.0.2.1:5 [01/Dec/2026:10:00:00.000] https_in~ web/s1 0/0/0/1/1 200 10 - - --NI 1/1/0/0/0 0/0 {a.id} "GET ` + path + ` HTTP/1.1"`
}

func appendTo(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func follow(t *testing.T, p string, after int64, want int) (int64, bool, []Line) {
	t.Helper()
	lines, next, skipped, err := Follow(p, after)
	if err != nil || len(lines) != want {
		t.Fatalf("after %d: %d lines, want %d (%v)", after, len(lines), want, err)
	}
	return next, skipped, lines
}

func size(p string) int64 { st, _ := os.Stat(p); return st.Size() }

func TestFollow(t *testing.T) {
	p := filepath.Join(t.TempDir(), "haproxy.log")
	appendTo(t, p, followLine("/a")+"\n"+followLine("/b")+"\nhaproxy[1]: Loading success.\n"+followLine("/c")+"\n")
	next, skipped, _ := follow(t, p, -1, 3)
	if next != size(p) || skipped {
		t.Fatalf("first: next %d size %d skipped %v", next, size(p), skipped)
	}
	appendTo(t, p, followLine("/d")+"\n"+followLine("/e")+"\n")
	next, _, got := follow(t, p, next, 2)
	if got[0].Path != "/d" || got[1].Path != "/e" {
		t.Fatalf("appended: %q %q", got[0].Path, got[1].Path)
	}

	// A half-written line waits for its newline.
	appendTo(t, p, followLine("/f"))
	same, _, _ := follow(t, p, next, 0)
	if same != next {
		t.Fatalf("partial moved the position: %d -> %d", next, same)
	}
	appendTo(t, p, "\n")
	next, _, _ = follow(t, p, next, 1)

	// Rotation: the file is now shorter than the position.
	if err := os.WriteFile(p, []byte(followLine("/new")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	next, skipped, got = follow(t, p, next, 1)
	if skipped || got[0].Path != "/new" || next != size(p) {
		t.Fatalf("rotated: %v %q %d", skipped, got[0].Path, next)
	}

	// Too much to catch up: the older part is skipped.
	var b strings.Builder
	for i := 0; b.Len() < followMax+1000; i++ {
		b.WriteString(followLine(fmt.Sprintf("/n%d", i)) + "\n")
	}
	appendTo(t, p, b.String())
	lines, end, skipped, err := Follow(p, next)
	if err != nil || !skipped || end != size(p) || len(lines) == 0 {
		t.Fatalf("skip: %v %d %d %v", skipped, end, len(lines), err)
	}
	if !strings.HasPrefix(lines[0].Raw, "192.0.2.1:5 ") {
		t.Fatalf("first line is not whole: %q", lines[0].Raw)
	}
}

// A replacement file can already be longer than the old position.
func TestFollowRotatedAndOutgrown(t *testing.T) {
	p := filepath.Join(t.TempDir(), "haproxy.log")
	appendTo(t, p, followLine("/a")+"\n")
	next, _, _ := follow(t, p, -1, 1)
	body := followLine("/"+strings.Repeat("x", 300)) + "\n" + followLine("/y") + "\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, skipped, got := follow(t, p, next, 2)
	if !skipped || got[0].ClientIP != "192.0.2.1" {
		t.Fatalf("skipped %v, first %q", skipped, got[0].ClientIP)
	}
}

func TestPathNeverShowsQuery(t *testing.T) {
	for target, want := range map[string]string{
		"/login?next=https://app.id/reset/SECRET": "/login",
		"/wp-login.php?x=://a/healthz":            "/wp-login.php",
		"https://a.id:443/p?q=1":                  "/p",
		"https://a.id":                            "/",
		"https://a.id?next=https://b.id/SECRET":   "/",
		"/go/https://b.id/x":                      "/go/https://b.id/x",
	} {
		if got := normalizePath(target); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", target, got, want)
		}
	}
}
