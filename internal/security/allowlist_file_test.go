package security

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileAllowlist_MatchesIPsAndRanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist_ip.lst")
	if err := os.WriteFile(path, []byte("# office\n203.0.113.7\n198.51.100.0/24\n\nnot-an-ip\n2001:db8::/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewFileAllowlist(path)
	for ip, want := range map[string]bool{
		"203.0.113.7": true, "::ffff:203.0.113.7": true, "198.51.100.200": true,
		"2001:db8::1": true, "203.0.113.8": false, "garbage": false,
	} {
		if got := a.Contains(ip); got != want {
			t.Errorf("Contains(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestFileAllowlist_MissingFileMatchesNothing(t *testing.T) {
	a := NewFileAllowlist(filepath.Join(t.TempDir(), "absent.lst"))
	if a.Contains("203.0.113.7") {
		t.Error("a missing file must match nothing")
	}
	var nilList *FileAllowlist
	if nilList.Contains("203.0.113.7") {
		t.Error("a nil allowlist must match nothing")
	}
}

// Operators edit the file from the ACL page; the next check must see it
// without a restart.
func TestFileAllowlist_PicksUpEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist_ip.lst")
	if err := os.WriteFile(path, []byte("203.0.113.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewFileAllowlist(path)
	if !a.Contains("203.0.113.7") {
		t.Fatal("first read failed")
	}
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if a.Contains("203.0.113.7") || !a.Contains("192.0.2.1") {
		t.Error("an edited file was not reloaded")
	}
}

func TestRunner_DropsDetectionsForFileAllowlistedIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist_ip.lst")
	if err := os.WriteFile(path, []byte("203.0.113.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Runner{Allowlist: NewFileAllowlist(path)}
	out := r.dropWhitelisted([]Detection{
		{Rule: RulePathScan, SubjectType: SubjectIP, Subject: "203.0.113.7"},
		{Rule: RulePathScan, SubjectType: SubjectIP, Subject: "192.0.2.9"},
		{Rule: RuleBackendAbuse, SubjectType: SubjectBackend, Subject: "web"},
	})
	if len(out) != 2 || out[0].Subject != "192.0.2.9" || out[1].Subject != "web" {
		t.Errorf("dropWhitelisted = %+v", out)
	}
}
