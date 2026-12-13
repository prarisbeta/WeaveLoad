package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFwPlan_PrintsDropsAndHonoursEveryAllowlist(t *testing.T) {
	dir := t.TempDir()
	block := write(t, dir, "block.lst", "203.0.113.7\n116.66.200.121\n198.51.100.9\n10.0.0.5\n")
	allow := write(t, dir, "allow.lst", "# office\n198.51.100.9\n")
	admin := write(t, dir, "admin.lst", "116.66.200.0/24\n")

	var out, errOut bytes.Buffer
	code := runFwPlan([]string{"--blocklist", block, "--allow", allow + "," + admin}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, errOut.String())
	}
	if got := strings.TrimSpace(out.String()); got != "v4 203.0.113.7/32" {
		t.Errorf("stdout = %q, want only v4 203.0.113.7/32", got)
	}
	for _, want := range []string{"skip 116.66.200.121 allowlisted", "skip 198.51.100.9 allowlisted", "skip 10.0.0.5 reserved"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr missing %q:\n%s", want, errOut.String())
		}
	}
}

// A blocklist that cannot be read must stop the run, not look like "nothing to
// block" and let a script flush the firewall.
func TestFwPlan_UnreadableBlocklistFails(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runFwPlan([]string{"--blocklist", filepath.Join(t.TempDir(), "missing.lst")}, &out, &errOut); code == 0 {
		t.Fatal("exit 0 for a missing blocklist")
	}
	if out.Len() != 0 {
		t.Errorf("printed a plan anyway: %q", out.String())
	}
}

// Only a missing allowlist file is tolerated (no one to protect yet); an
// unreadable one that exists is not.
func TestFwPlan_MissingAllowlistIsFine(t *testing.T) {
	dir := t.TempDir()
	block := write(t, dir, "block.lst", "203.0.113.7\n")
	var out, errOut bytes.Buffer
	if code := runFwPlan([]string{"--blocklist", block, "--allow", filepath.Join(dir, "none.lst")}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "v4 203.0.113.7/32") {
		t.Errorf("stdout = %q", out.String())
	}
}
