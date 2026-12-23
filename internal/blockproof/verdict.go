package blockproof

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"haproxy-gui/internal/haproxycfg"
)

// The verdicts a target can get.
const (
	Proven       = "proven"        // every path was refused, by the blocklist
	Leak         = "leak"          // at least one path was let through
	Allowlisted  = "allowlisted"   // the allowlist overrides the block
	NotInstalled = "not_installed" // a frontend lacks the rule or the probe
	Unknown      = "unknown"       // no trustworthy answer
)

// rank orders the verdicts, worst first.
var rank = map[string]int{Leak: 0, NotInstalled: 1, Unknown: 2, Allowlisted: 3, Proven: 4}

// Answer is what one probe returned.
type Answer struct {
	Code int
	Err  error
}

// Input is everything known about one address at one frontend.
type Input struct {
	Frontend string
	Addr     netip.Addr
	State    haproxycfg.ProbeState
	// ControlDirect and ControlCF are the answers for an address nobody
	// blocks. Anything but 204 means another rule answers everyone.
	ControlDirect, ControlCF Answer
	Direct, CF               Answer
	InBlocklist, InAllowlist bool  // what HAProxy's memory holds
	MatchErr                 error // set when that could not be read
}

// Verdict is a status and, unless it is Proven, the reason in words.
type Verdict struct{ Status, Detail string }

// Judge turns the answers for one address at one frontend into a verdict. The
// checks run in order and the first that applies wins.
func Judge(in Input) Verdict {
	unknown := func(format string, a ...any) Verdict {
		return Verdict{Unknown, in.Frontend + ": " + fmt.Sprintf(format, a...)}
	}
	if !in.State.Blocklist {
		return Verdict{NotInstalled, in.Frontend + ": aturan blokir belum dipasang"}
	}
	if !in.State.Probe {
		return Verdict{NotInstalled, in.Frontend + ": uji blokir belum dipasang"}
	}
	for _, a := range []Answer{in.ControlDirect, in.ControlCF, in.Direct, in.CF} {
		if a.Err != nil {
			return unknown("uji gagal: %v", a.Err)
		}
		if a.Code != http.StatusForbidden && a.Code != http.StatusNoContent {
			return unknown("HAProxy menjawab %d, bukan 403 atau 204", a.Code)
		}
	}
	if in.ControlDirect.Code != http.StatusNoContent || in.ControlCF.Code != http.StatusNoContent {
		return unknown("alamat yang tidak diblokir juga ditolak, ada aturan lain yang menjawab semua orang")
	}
	if in.MatchErr != nil {
		return unknown("daftar di memori HAProxy tidak bisa dibaca: %v", in.MatchErr)
	}
	if in.InAllowlist {
		return Verdict{Allowlisted, in.Addr.String() + " juga ada di allowlist, jadi tidak ditolak"}
	}
	if in.Direct.Code == http.StatusNoContent && isCloudflare(in.Addr) {
		return Verdict{Leak, in.Frontend + ": alamat Cloudflare tidak ditolak pada koneksi langsung, karena membawa pengunjung lain"}
	}
	if in.Direct.Code == http.StatusNoContent {
		return Verdict{Leak, fmt.Sprintf("%s: %s lolos lewat koneksi langsung", in.Frontend, in.Addr)}
	}
	if in.CF.Code == http.StatusNoContent {
		return Verdict{Leak, fmt.Sprintf("%s: %s lolos lewat Cloudflare", in.Frontend, in.Addr)}
	}
	if !in.InBlocklist {
		return unknown("Ditolak oleh aturan lain, bukan oleh blocklist")
	}
	return Verdict{Status: Proven}
}

// Worst returns the verdict that needs attention most. No verdict at all is
// not a proof of anything.
func Worst(vs []Verdict) Verdict {
	if len(vs) == 0 {
		return Verdict{Unknown, "tidak ada frontend publik yang bisa diuji"}
	}
	worst := vs[0]
	for _, v := range vs[1:] {
		if rank[v.Status] < rank[worst.Status] {
			worst = v
		}
	}
	return worst
}

var cloudflare = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range strings.Fields(haproxycfg.CloudflareCIDRs) {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func isCloudflare(a netip.Addr) bool {
	for _, p := range cloudflare {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
