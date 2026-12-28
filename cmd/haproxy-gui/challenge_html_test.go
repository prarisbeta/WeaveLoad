package main

import (
	"os"
	"strings"
	"testing"
)

// HAProxy reads the page as a log format, so a lone "%" would break it.
func TestChallengeHTML(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/challenge.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	if rest := strings.ReplaceAll(strings.Replace(page, "%[var(txn.gui_ch_seed)]", "", 1), "%%", ""); strings.Contains(rest, "%") || rest == page {
		t.Error("page must hold the seed once and escape every other %")
	}
	for _, want := range []string{"<noscript>", "crypto.subtle", "SameSite=Lax", "Secure", "sessionStorage", "gui_pow="} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(page, "http://") || strings.Contains(page, "https://") {
		t.Error("page must not load anything from elsewhere")
	}
}
