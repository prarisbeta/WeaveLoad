package haproxycfg

import (
	"strings"
	"testing"
)

const fpCfg = `global
    log stdout local0

frontend https_in
    bind :443
    mode http
    capture request header Host len 64
    use_backend b

frontend http_in
    bind :80
    mode http
    capture request header Host len 64
    default_backend b

frontend no_capture
    bind :81
    mode http
    default_backend b

backend b
    server s 127.0.0.1:1
`

func TestSetFingerprint_AddsFencedLinesAfterHostCapture(t *testing.T) {
	out, changed, err := SetFingerprint(fpCfg, []string{"https_in", "http_in"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 2 {
		t.Fatalf("changed = %v", changed)
	}
	lines := strings.Split(out, "\n")
	host := -1
	for i, l := range lines {
		if strings.Contains(l, "capture request header Host len 64") {
			host = i
			break
		}
	}
	want := []string{
		"# haproxy-gui:fingerprint begin",
		"capture request header User-Agent len 256",
		"capture request header Accept-Language len 32",
		"http-request capture req.hdr_names(:),xxh32 len 10",
		"# haproxy-gui:fingerprint end",
	}
	for i, w := range want {
		if got := strings.TrimSpace(lines[host+1+i]); got != w {
			t.Errorf("line %d after Host capture = %q, want %q", i, got, w)
		}
	}
	if strings.Count(out, FingerprintBegin) != 2 {
		t.Errorf("want one block per frontend:\n%s", out)
	}
}

func TestSetFingerprint_Idempotent(t *testing.T) {
	once, _, _ := SetFingerprint(fpCfg, []string{"https_in"}, true)
	twice, changed, err := SetFingerprint(once, []string{"https_in"}, true)
	if err != nil || twice != once || len(changed) != 0 {
		t.Errorf("second run changed things: err=%v changed=%v", err, changed)
	}
}

func TestSetFingerprint_RemoveRestoresOriginal(t *testing.T) {
	on, _, _ := SetFingerprint(fpCfg, []string{"https_in", "http_in"}, true)
	off, changed, err := SetFingerprint(on, []string{"https_in", "http_in"}, false)
	if err != nil || off != fpCfg || len(changed) != 2 {
		t.Errorf("remove: err=%v changed=%v equal=%v", err, changed, off == fpCfg)
	}
}

func TestSetFingerprint_SkipsFrontendWithoutHostCapture(t *testing.T) {
	out, changed, err := SetFingerprint(fpCfg, []string{"no_capture"}, true)
	if err != nil || out != fpCfg || len(changed) != 0 {
		t.Errorf("a frontend without the Host capture must be left alone: err=%v changed=%v", err, changed)
	}
}

func TestSetFingerprint_UnknownFrontendIsError(t *testing.T) {
	if _, _, err := SetFingerprint(fpCfg, []string{"nope"}, true); err == nil {
		t.Error("expected an error for a missing frontend")
	}
}

func TestFingerprintEnabled(t *testing.T) {
	on, _, _ := SetFingerprint(fpCfg, []string{"https_in"}, true)
	got := FingerprintEnabled(on, []string{"https_in", "http_in", "ghost"})
	if !got["https_in"] || got["http_in"] {
		t.Errorf("FingerprintEnabled = %v", got)
	}
	if _, ok := got["ghost"]; ok {
		t.Error("a missing frontend must be left out")
	}
}
