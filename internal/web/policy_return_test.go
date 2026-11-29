package web

import "testing"

func TestPolicyReturnTarget(t *testing.T) {
	for in, want := range map[string]string{
		"":                         "/policy",
		"/secops?tab=pending":      "/secops?tab=pending",
		"/secops":                  "/secops",
		"https://evil.example/":    "/policy",
		"//evil.example":           "/policy",
		"/secops?x=\r\nSet-Cookie": "/policy",
		"/other":                   "/policy",
	} {
		if got := policyReturnTarget(in); got != want {
			t.Errorf("policyReturnTarget(%q) = %q, want %q", in, got, want)
		}
	}
}
