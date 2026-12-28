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
