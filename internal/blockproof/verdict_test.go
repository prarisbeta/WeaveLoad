package blockproof

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"haproxy-gui/internal/haproxycfg"
)

func healthy() Input {
	return Input{
		Frontend: "https_in", Addr: netip.MustParseAddr("203.0.113.9"),
		State:         haproxycfg.ProbeState{Blocklist: true, Probe: true},
		ControlDirect: Answer{Code: 204}, ControlCF: Answer{Code: 204},
		Direct: Answer{Code: 403}, CF: Answer{Code: 403},
		InBlocklist: true,
	}
}

func TestJudge(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name   string
		change func(*Input)
		status string
		detail []string
	}{
		{"proven", func(*Input) {}, Proven, nil},
		{"no blocklist rule", func(i *Input) { i.State.Blocklist = false }, NotInstalled, []string{"https_in"}},
		{"no probe", func(i *Input) { i.State.Probe = false }, NotInstalled, []string{"https_in"}},
		{"socket error", func(i *Input) { i.Direct = Answer{Err: boom} }, Unknown, []string{"https_in", "boom"}},
		{"odd status", func(i *Input) { i.CF = Answer{Code: 503} }, Unknown, []string{"503"}},
		{"control refused", func(i *Input) { i.ControlDirect = Answer{Code: 403} }, Unknown, []string{"aturan lain"}},
		{"cloudflare control refused", func(i *Input) { i.ControlCF = Answer{Code: 403} }, Unknown, []string{"aturan lain"}},
		{"control error", func(i *Input) { i.ControlDirect = Answer{Err: boom} }, Unknown, []string{"boom"}},
		{"acl error", func(i *Input) { i.MatchErr = boom }, Unknown, []string{"boom"}},
		{"allowlisted", func(i *Input) {
			i.InAllowlist = true
			i.Direct, i.CF = Answer{Code: 204}, Answer{Code: 204}
		}, Allowlisted, nil},
		{"leak direct", func(i *Input) { i.Direct = Answer{Code: 204} }, Leak, []string{"https_in", "langsung"}},
		{"leak cloudflare", func(i *Input) { i.CF = Answer{Code: 204} }, Leak, []string{"https_in", "Cloudflare"}},
		{"cloudflare address", func(i *Input) {
			i.Direct, i.Addr = Answer{Code: 204}, netip.MustParseAddr("173.245.48.5")
		}, Leak, []string{"alamat Cloudflare tidak ditolak pada koneksi langsung"}},
		{"refused by another rule", func(i *Input) { i.InBlocklist = false }, Unknown, []string{"Ditolak oleh aturan lain"}},
	}
	for _, c := range cases {
		in := healthy()
		c.change(&in)
		got := Judge(in)
		if got.Status != c.status {
			t.Errorf("%s: status %q (%s), want %q", c.name, got.Status, got.Detail, c.status)
		}
		for _, w := range c.detail {
			if !strings.Contains(got.Detail, w) {
				t.Errorf("%s: detail %q lacks %q", c.name, got.Detail, w)
			}
		}
	}
}

func TestWorst(t *testing.T) {
	order := []string{Leak, NotInstalled, Unknown, Allowlisted, Proven}
	for i, worse := range order {
		for _, better := range order[i:] {
			for _, pair := range [][]Verdict{{{Status: worse, Detail: "w"}, {Status: better}}, {{Status: better}, {Status: worse, Detail: "w"}}} {
				if got := Worst(pair); got.Status != worse {
					t.Errorf("Worst(%v) = %q, want %q", pair, got.Status, worse)
				}
			}
		}
	}
	if got := Worst(nil); got.Status != Unknown {
		t.Errorf("Worst(nil) = %q, want unknown", got.Status)
	}
}
