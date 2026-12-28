package haproxylog

import (
	"net"
	"strings"
)

// NormalizeHost makes a Host value comparable: lower case, without port or
// trailing dot.
func NormalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.TrimSuffix(h, ".")
}
