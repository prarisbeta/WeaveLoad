package security

import (
	"crypto/sha1"
	"encoding/hex"

	"haproxy-gui/internal/haproxylog"
)

// IPMeta is what the latest request from one IP looked like.
type IPMeta struct {
	Frontend    string
	Host        string
	Pool        string // the backend pool the latest routed request reached
	Fingerprint string // empty when the log has no client capture
}

func (m *IPMeta) update(l haproxylog.Line) {
	if l.Frontend != "" {
		m.Frontend = l.Frontend
	}
	if l.Host != "" {
		m.Host = l.Host
	}
	// A request HAProxy denied or could not route has no server; its "backend"
	// is just the frontend's own name, which is not a pool.
	if l.Backend != "" && l.Server != "" && l.Server != "<NOSRV>" {
		m.Pool = l.Backend
	}
	if fp := ClientFingerprint(l); fp != "" {
		m.Fingerprint = fp
	}
}

// stamp copies the frontend and host onto d and into its evidence, which is
// what gets stored, so notices and the blocked-IP view can say which site an
// attack hit.
func (m IPMeta) stamp(d *Detection) {
	d.Frontend, d.Host = m.Frontend, m.Host
	if d.Evidence == nil {
		d.Evidence = map[string]any{}
	}
	if m.Frontend != "" {
		d.Evidence["frontend"] = m.Frontend
	}
	if m.Host != "" {
		d.Evidence["host"] = m.Host
	}
	// A rule that already knows its pool (backend_abuse) keeps it.
	if d.Pool == "" && m.Pool != "" {
		d.Pool = m.Pool
		d.Evidence["pool"] = m.Pool
	}
}

// ClientFingerprint is a short stable identifier for the client software
// behind a request: its User-Agent, Accept-Language and header order. It is
// empty when the access log carries none of them, so clients are never
// grouped on a missing value.
func ClientFingerprint(l haproxylog.Line) string {
	if l.UserAgent == "" && l.AcceptLanguage == "" && l.HeaderHash == "" {
		return ""
	}
	sum := sha1.Sum([]byte(l.UserAgent + "\x00" + l.AcceptLanguage + "\x00" + l.HeaderHash))
	return hex.EncodeToString(sum[:4])
}
