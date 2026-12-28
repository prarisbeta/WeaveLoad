package haproxycfg

import (
	"fmt"
	"strings"
)

// Markers that fence the capture lines the GUI writes, so they can be found
// again and removed cleanly.
const (
	FingerprintBegin = "# haproxy-gui:fingerprint begin"
	FingerprintEnd   = "# haproxy-gui:fingerprint end"

	hostCaptureLine = "capture request header Host len 64"
)

// FingerprintLines are the captures that follow the Host capture. HAProxy
// numbers captured headers in declaration order, so these become the second,
// third and fourth values of the "{...}" block in the access log, which is the
// order haproxylog.Line reads them in: User-Agent, Accept-Language and a hash
// of the header names in the order the client sent them.
func FingerprintLines(indent string) []string {
	return []string{
		indent + FingerprintBegin,
		indent + "capture request header User-Agent len 256",
		indent + "capture request header Accept-Language len 32",
		indent + "http-request capture req.hdr_names(:),xxh32 len 10",
		indent + FingerprintEnd,
	}
}

// FingerprintEnabled reports which of the given frontends carry the capture
// block. Frontends that do not exist are left out of the result.
func FingerprintEnabled(content string, frontends []string) map[string]bool {
	lines := strings.Split(content, "\n")
	out := map[string]bool{}
	for _, f := range frontends {
		start, end := frontendRange(lines, f)
		if start < 0 {
			continue
		}
		out[f] = strings.Contains(strings.Join(lines[start:end], "\n"), FingerprintBegin)
	}
	return out
}

// SetFingerprint adds (on) or removes (off) the capture block in each named
// frontend and returns the names it changed. The block goes right after the
// Host capture line, which keeps Host the first value in the log; a frontend
// without that line is left alone, since the positions would shift. Idempotent.
// A named frontend that does not exist is an error.
func SetFingerprint(content string, frontends []string, on bool) (string, []string, error) {
	text := content
	var changed []string
	for _, f := range frontends {
		lines := strings.Split(text, "\n")
		start, end := frontendRange(lines, f)
		if start < 0 {
			return content, nil, fmt.Errorf("no frontend %q found", f)
		}
		has := strings.Contains(strings.Join(lines[start:end], "\n"), FingerprintBegin)
		switch {
		case on && has, !on && !has:
			continue
		case !on:
			text = strings.Join(removeFenced(lines, start, end), "\n")
			changed = append(changed, f)
			continue
		}
		at := -1
		for i := start + 1; i < end; i++ {
			if strings.Contains(lines[i], hostCaptureLine) {
				at = i + 1
				break
			}
		}
		if at < 0 {
			continue
		}
		indent := lines[at-1][:len(lines[at-1])-len(strings.TrimLeft(lines[at-1], " \t"))]
		out := append([]string{}, lines[:at]...)
		out = append(out, FingerprintLines(indent)...)
		out = append(out, lines[at:]...)
		text = strings.Join(out, "\n")
		changed = append(changed, f)
	}
	return text, changed, nil
}

// removeFenced returns lines without the fingerprint block inside [start,end).
func removeFenced(lines []string, start, end int) []string {
	out := make([]string, 0, len(lines))
	skip := false
	for i, l := range lines {
		in := i >= start && i < end
		switch {
		case in && strings.Contains(l, FingerprintBegin):
			skip = true
		case skip && strings.Contains(l, FingerprintEnd):
			skip = false
		case !skip:
			out = append(out, l)
		}
	}
	return out
}
