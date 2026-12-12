package ai

import (
	"net"
	"strings"
	"unicode"
)

// CleanUntrusted makes text that the model or an attacker can shape safe to
// show or pass on: control characters (newlines become spaces), zero-width
// characters and bidi overrides are dropped, and the result is cut to at
// most max runes.
func CleanUntrusted(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range stripInvisible(s) {
		if n >= max {
			break
		}
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// stripInvisible drops control characters (newlines and tabs stay), zero-width
// characters and bidi overrides, which can hide or reorder text.
func stripInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case unicode.IsControl(r), isInvisible(r):
			return -1
		}
		return r
	}, s)
}

func isInvisible(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x200E, 0x200F:
		return true
	}
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// ValidateRecommendations keeps only recommendations whose action is one of
// types and whose target is a well-formed IP (block_ip) or "backend/server"
// (drain_server) that also appeared in the data the tools returned, so the
// model cannot propose a target it never saw.
func ValidateRecommendations(recs []Recommendation, types []string, seen map[string]bool) []Recommendation {
	var out []Recommendation
	for _, r := range recs {
		if !containsStr(types, r.Action) || !seen[r.Target] {
			continue
		}
		switch r.Action {
		case "block_ip":
			if net.ParseIP(r.Target) == nil {
				continue
			}
		case "drain_server":
			parts := strings.Split(r.Target, "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// collectTargets records every token in a tool result that could name an IP
// or a backend/server, so ValidateRecommendations can check against it.
func collectTargets(result string, seen map[string]bool) {
	fields := strings.FieldsFunc(result, func(r rune) bool {
		return !(r == '.' || r == ':' || r == '/' || r == '-' || r == '_' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'))
	})
	for _, f := range fields {
		if net.ParseIP(f) != nil || strings.Contains(f, "/") {
			seen[f] = true
		}
	}
}

// actionTypes are the action names the copilot may recommend. Kept as strings
// so this package does not depend on the policy package.
var actionTypes = []string{"block_ip", "drain_server"}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
