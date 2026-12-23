package haproxylog

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func servedLine(ip string, at time.Time, frontend, server, status, path string) string {
	return "Dec 23 10:00:00 h haproxy[1]: " + ip + ":1234 [" + at.Format("02/Jan/2006:15:04:05.000") + "] " +
		frontend + " web/" + server + ` 0/0/1/1/2 ` + status + ` 100 - - ---- 1/1/0/0/0 0/0 {oms.example.id} "GET ` + path + ` HTTP/1.1"` + "\n"
}

func TestServedSince(t *testing.T) {
	cut := time.Date(2026, 12, 23, 10, 0, 0, 0, time.Local)
	after := cut.Add(time.Minute)
	log := servedLine("1.1.1.1", after, "https_in~", "node01", "200", "/first") +
		servedLine("1.1.1.1", after.Add(time.Minute), "https_in~", "node01", "200", "/latest") +
		servedLine("2.2.2.2", cut.Add(-time.Minute), "https_in~", "node01", "200", "/before") +
		servedLine("3.3.3.3", after, "https_in~", "<NOSRV>", "403", "/denied") +
		servedLine("4.4.4.4", after, "http_in", "<NOSRV>", "301", "/redirect") +
		servedLine("5.5.5.5", after, "https_gui_in~", "gui", "200", "/gui") +
		servedLine("198.51.100.77", after, "http_in", "node02", "200", "/range") +
		servedLine("::ffff:6.6.6.6", after, "http_in", "node02", "200", "/mapped") +
		servedLine("198.51.100.78", after.Add(time.Minute), "http_in", "node02", "200", "/exempt") +
		"Dec 23 10:00:00 h haproxy[1]: haproxy-gui listening\n"
	path := filepath.Join(t.TempDir(), "haproxy.log")
	if err := os.WriteFile(path, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	since := map[netip.Prefix]time.Time{}
	for _, p := range []string{"1.1.1.1/32", "2.2.2.2/32", "3.3.3.3/32", "4.4.4.4/32", "5.5.5.5/32", "198.51.100.0/24", "6.6.6.6/32"} {
		since[netip.MustParsePrefix(p)] = cut
	}
	got, err := ServedSince(path, since, "https_gui_in", func(a netip.Addr) bool { return a.String() == "198.51.100.78" })
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"1.1.1.1/32": "/latest", "198.51.100.0/24": "/range", "6.6.6.6/32": "/mapped"}
	if len(got) != len(want) {
		t.Errorf("got %d targets: %+v", len(got), got)
	}
	for p, path := range want {
		if l := got[netip.MustParsePrefix(p)]; l.Path != path {
			t.Errorf("%s: path = %q, want %q", p, l.Path, path)
		}
	}
	if _, err := ServedSince(path+".missing", since, "", nil); err == nil {
		t.Error("want an error for a missing log")
	}
}
