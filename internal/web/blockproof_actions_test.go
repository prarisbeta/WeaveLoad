package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/blockproof"
	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

const probeCfg = "frontend http_in\n    bind :80\n    default_backend b\n\nfrontend https_in\n    bind :443\n    default_backend b\n\nbackend b\n    server a 10.0.0.1:80\n"

// notice is the one-shot message a redirect left for the next page.
func notice(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "policy_notice" {
			v, _ := url.QueryUnescape(c.Value)
			return v
		}
	}
	return ""
}

func enforcedCfg(t *testing.T) string {
	t.Helper()
	out, _, err := haproxycfg.EnsureBlocklistDeny(probeCfg, BlocklistFrontends)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func installedCfg(t *testing.T) string {
	t.Helper()
	out, _, err := haproxycfg.EnsureProbe(enforcedCfg(t), BlocklistFrontends)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestProbeInstall(t *testing.T) {
	good := cfgfile.ApplyResult{OK: true}
	cases := []struct {
		name, active, action, want string
		apply                      cfgfile.ApplyResult
		drafts, after              int
		installed                  bool
		audit                      string
	}{
		{"installs", enforcedCfg(t), "", "Uji blokir terpasang", good, 1, 1, true, "blocklist.probe_install"},
		{"removes", installedCfg(t), "remove", "Uji blokir dilepas", good, 1, 0, false, "blocklist.probe_remove"},
		{"already installed", installedCfg(t), "", "sudah terpasang", good, 0, 0, false, ""},
		{"nothing to remove", enforcedCfg(t), "remove", "belum terpasang", good, 0, 0, false, ""},
		{"no blocklist rule", probeCfg, "", "Gagal:", good, 0, 0, false, ""},
		{"no public frontend", "global\n", "", "Gagal:", good, 0, 0, false, ""},
		{"rolled back", enforcedCfg(t), "", "dikembalikan", cfgfile.ApplyResult{OK: false}, 1, 0, true, "blocklist.probe_install"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cs := &fakeConfigStore{active: c.active, validateRes: cfgfile.ValidateResult{OK: true}, applyRes: c.apply}
			audit := &fakeAudit{}
			after := 0
			h := &ProbeInstall{PoolService: newPoolService(t, cs, audit), After: func() { after++ }}
			rec := serve(h, "POST /p", adminReq(http.MethodPost, "/p", url.Values{"action": {c.action}, "return": {"/security/blocked"}}))

			if got := notice(rec); !strings.Contains(got, c.want) {
				t.Errorf("notice = %q, want %q", got, c.want)
			}
			if loc := rec.Header().Get("Location"); loc != "/security/blocked" {
				t.Errorf("Location = %q", loc)
			}
			if len(cs.savedDrafts) != c.drafts || after != c.after {
				t.Fatalf("drafts = %d, after = %d; want %d, %d", len(cs.savedDrafts), after, c.drafts, c.after)
			}
			if c.drafts == 1 {
				on := haproxycfg.ProbeStates(cs.savedDrafts[0], BlocklistFrontends)["https_in"].Probe
				if on != c.installed {
					t.Errorf("probe in draft = %v, want %v", on, c.installed)
				}
				if len(audit.entries) != 1 || audit.entries[0].Action != c.audit {
					t.Errorf("audit = %+v, want %s", audit.entries, c.audit)
				}
			}
		})
	}
}

type fakeProver struct {
	tested []string
	rounds chan int
	err    error
}

func (f *fakeProver) TestOne(_ context.Context, target string) (store.BlockProof, error) {
	f.tested = append(f.tested, target)
	return store.BlockProof{Target: target, Status: blockproof.Leak, Detail: "http_in menjawab 204"}, f.err
}

func (f *fakeProver) Round(_ context.Context, limit int) (int, error) {
	f.rounds <- limit
	return 1, nil
}

func TestProbeRun(t *testing.T) {
	setup := func() (*ProbeRun, *fakeProver, *fakeAudit) {
		p, audit := &fakeProver{rounds: make(chan int, 1)}, &fakeAudit{}
		return &ProbeRun{Prover: p, Audit: audit, Targets: func() ([]string, error) {
			return []string{"203.0.113.9", "198.51.100.0/24"}, nil
		}}, p, audit
	}
	post := func(h *ProbeRun, target string) string {
		return notice(serve(h, "POST /p", adminReq(http.MethodPost, "/p", url.Values{"target": {target}})))
	}

	t.Run("one listed target", func(t *testing.T) {
		h, p, audit := setup()
		got := post(h, "203.0.113.9")
		for _, want := range []string{"Gagal", "203.0.113.9", "Bocor", "http_in menjawab 204"} {
			if !strings.Contains(got, want) {
				t.Errorf("notice %q lacks %q", got, want)
			}
		}
		if len(p.tested) != 1 || len(audit.entries) != 1 || audit.entries[0].Action != "blocklist.probe" {
			t.Errorf("tested = %v, audit = %+v", p.tested, audit.entries)
		}
	})
	t.Run("target not on the blocklist", func(t *testing.T) {
		h, p, audit := setup()
		got := post(h, "192.0.2.77")
		if !strings.HasPrefix(got, "Gagal: target tidak ada di blocklist") || len(p.tested) != 0 || len(audit.entries) != 0 {
			t.Errorf("notice = %q, tested = %v, audit = %+v", got, p.tested, audit.entries)
		}
	})
	t.Run("test fails", func(t *testing.T) {
		h, p, _ := setup()
		p.err = errors.New("database terkunci")
		if got := post(h, "203.0.113.9"); !strings.HasPrefix(got, "Gagal:") {
			t.Errorf("notice = %q", got)
		}
	})
	t.Run("all targets in the background", func(t *testing.T) {
		h, _, audit := setup()
		if got := post(h, ""); got != "Uji berjalan. Muat ulang halaman ini sebentar lagi." {
			t.Errorf("notice = %q", got)
		}
		select {
		case limit := <-h.Prover.(*fakeProver).rounds:
			if limit != 200 {
				t.Errorf("limit = %d", limit)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no round ran")
		}
		if len(audit.entries) != 1 {
			t.Errorf("audit = %+v", audit.entries)
		}
	})
}

func TestPolicyReturnTarget_BlockedPage(t *testing.T) {
	for in, want := range map[string]string{
		"/security/blocked": "/security/blocked", "/security/blocked.evil": "/policy",
		"/security/blocked?x=1": "/policy", "//evil": "/policy",
	} {
		if got := policyReturnTarget(in); got != want {
			t.Errorf("policyReturnTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// Installing the probe waits for a pool change already in progress.
func TestProbeInstall_WaitsForOtherConfigChanges(t *testing.T) {
	cs := &fakeConfigStore{active: enforcedCfg(t), validateRes: cfgfile.ValidateResult{OK: true}, applyRes: cfgfile.ApplyResult{OK: true}}
	h := &ProbeInstall{PoolService: newPoolService(t, cs, &fakeAudit{})}
	h.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve(h, "POST /p", adminReq(http.MethodPost, "/p", url.Values{}))
	}()
	select {
	case <-done:
		t.Error("installed while another change held the config")
	case <-time.After(100 * time.Millisecond):
	}
	h.mu.Unlock()
	<-done
}

type slowProver struct {
	fakeProver
	release chan struct{}
}

func (s *slowProver) Round(context.Context, int) (int, error) { <-s.release; return 0, nil }

func TestProbeRun_OneFullRoundAtATime(t *testing.T) {
	p := &slowProver{release: make(chan struct{})}
	defer close(p.release)
	h := &ProbeRun{Prover: p, Audit: &fakeAudit{}, Targets: func() ([]string, error) { return nil, nil }}
	post := func() string {
		return notice(serve(h, "POST /p", adminReq(http.MethodPost, "/p", url.Values{})))
	}
	post()
	if got := post(); !strings.HasPrefix(got, "Uji masih berjalan") {
		t.Errorf("second notice = %q", got)
	}
}
