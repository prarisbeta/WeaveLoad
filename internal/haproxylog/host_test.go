package haproxylog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"OMS.cni.net.id:443": "oms.cni.net.id", "a.id": "a.id", " A.ID. ": "a.id",
		"[2001:db8::1]:443": "2001:db8::1", "": "",
	} {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanSkipsLinesOlderThanSinceAfterTheFirst(t *testing.T) {
	line := func(at string) string {
		return `Sep 25 lb haproxy[1]: 10.0.0.2:2222 [25/Sep/2026:` + at + `.000] http_in http_a/n1 0/0/0/1/1 200 1 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"`
	}
	path := filepath.Join(t.TempDir(), "h.log")
	body := line("07:00:00") + "\n" + line("08:00:00") + "\n" + line("09:00:00") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []string
	since := time.Date(2026, time.September, 25, 8, 30, 0, 0, time.Local)
	if err := Scan(path, since, func(l Line) { got = append(got, l.Time.Format("15:04")) }); err != nil {
		t.Fatal(err)
	}
	if want := "07:00 09:00"; strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}
