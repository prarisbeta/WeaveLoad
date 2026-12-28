package main

import (
	"os"
	"strings"
	"testing"
)

// The bell in the header already carries this count and links to Pusat
// Keamanan, so the dashboard does not repeat it.
func TestDashboardHasNoAttentionPanel(t *testing.T) {
	src, err := os.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "needs-attention") {
		t.Error("dashboard still repeats the bell's count")
	}
}
