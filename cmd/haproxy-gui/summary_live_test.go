package main

import (
	"strings"
	"testing"
)

// Ringkasan shows the same live rows as Trafik, so it loads the same script.
func TestSummaryUsesLiveRoute(t *testing.T) {
	page, err := templatesFS.ReadFile("templates/summary.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`data-only="attack"`, `data-layer="{{.LiveLayer}}"`, `id="live-list"`, `src="/static/live.js"`, "{{range .Curves}}"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("missing %q", want)
		}
	}
}
