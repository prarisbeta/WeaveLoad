package main

import (
	"os"
	"strings"
	"testing"
)

// The attacks page and its CSV show addresses, so both need view_security.
func TestAttacksRoutesNeedViewSecurity(t *testing.T) {
	src, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{`"GET /security"`, `"GET /security/export.csv"`, `"GET /security/engine"`} {
		found := false
		for _, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "mux.Handle("+route) && strings.Contains(line, "requireViewSecurity") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s is not registered behind requireViewSecurity", route)
		}
	}
}

// A .btn sets display, which would otherwise beat the hidden attribute.
func TestSavedViewButtonStaysHidden(t *testing.T) {
	css, err := os.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".attack-filter [hidden] { display: none; }") {
		t.Error("the hidden saved-view link would still show")
	}
}
