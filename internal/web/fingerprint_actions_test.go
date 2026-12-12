package web

import (
	"errors"
	"testing"
)

// stubConfig satisfies ConfigStore for the one method these tests use.
type stubConfig struct {
	ConfigStore
	text string
	err  error
}

func (s stubConfig) Active() (string, error) { return s.text, s.err }

func TestFingerprintGaps(t *testing.T) {
	cfg := "frontend https_in\n    mode http\n    capture request header Host len 64\n" +
		"frontend http_in\n    mode http\n    capture request header Host len 64\n" +
		"    # haproxy-gui:fingerprint begin\n    # haproxy-gui:fingerprint end\n"
	got := fingerprintGaps(stubConfig{text: cfg})
	if len(got) != 1 || got[0] != "https_in" {
		t.Errorf("gaps = %v, want [https_in]", got)
	}
	if g := fingerprintGaps(stubConfig{err: errors.New("x")}); g != nil {
		t.Errorf("unreadable config must show no warning, got %v", g)
	}
	if g := fingerprintGaps(nil); g != nil {
		t.Errorf("nil config must show no warning, got %v", g)
	}
}
