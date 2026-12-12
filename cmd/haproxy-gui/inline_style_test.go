package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// inlineStyleBaseline is the number of style="..." attributes each template
// may carry. Pages move to shared classes and their entry is lowered here.
// The count may never rise, and it must match exactly so a lowered entry
// cannot stay high and hide the next regression.
var inlineStyleBaseline = map[string]int{
	"acl.html":                 31,
	"ask.html":                 3,
	"audit.html":               3,
	"blocked.html":             4,
	"config.html":              27,
	"dashboard.html":           9,
	"error_pages.html":         43,
	"incident_detail.html":     52,
	"incident_new.html":        16,
	"incidents.html":           27,
	"integrations.html":        48,
	"layout.html":              0,
	"login.html":               1,
	"logs.html":                8,
	"nodes.html":               4,
	"policy.html":              8,
	"pools.html":               99,
	"queue.html":               25,
	"report_weekly.html":       7,
	"secops.html":              2,
	"security.html":            7,
	"security_event.html":      25,
	"security_ip.html":         9,
	"security_table.html":      4,
	"settings.html":            2,
	"traffic.html":             16,
	"user_search_results.html": 3,
	"users.html":               12,
	"waf.html":                 13,
}

// TestTemplates_NoNewInlineStyle is a ratchet: each template's style=
// count must equal its baseline. Rising counts are new inline styles;
// falling counts mean the baseline must be lowered to the new number.
func TestTemplates_NoNewInlineStyle(t *testing.T) {
	files, err := filepath.Glob("templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, path := range files {
		name := filepath.Base(path)
		seen[name] = true
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		got := strings.Count(string(raw), `style="`)
		want := inlineStyleBaseline[name]
		if got != want {
			t.Errorf("%s: %d inline style= attributes, baseline %d (rising: remove them; falling: lower the baseline)", name, got, want)
		}
	}
	for name, want := range inlineStyleBaseline {
		if !seen[name] {
			t.Errorf("%s in baseline but template missing (remove the entry), baseline %d", name, want)
		}
	}
}
