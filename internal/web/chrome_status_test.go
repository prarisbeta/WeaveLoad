package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

type probeStats struct {
	err   error
	calls int
}

func (f *probeStats) ShowStat() (string, error) { f.calls++; return "", f.err }

type fakeAttn struct {
	pending, alerts int
	calls           int
}

func (f *fakeAttn) ListPolicyActions(status string, _ int) ([]store.PolicyAction, error) {
	f.calls++
	if status == "pending" {
		return make([]store.PolicyAction, f.pending), nil
	}
	return nil, nil
}
func (f *fakeAttn) ListActiveAlerts(limit int) ([]store.Alert, error) {
	out := make([]store.Alert, min(f.alerts, limit))
	for i := range out {
		out[i].Status = "active"
	}
	return out, nil
}
func (f *fakeAttn) CountActiveAlerts() (int, error) { return f.alerts, nil }
func (f *fakeAttn) AckAlert(int64, string) error    { return nil }
func (f *fakeAttn) ListIncidents(store.IncidentFilter) ([]store.Incident, int, error) {
	return nil, 0, nil
}

func probeReq(role store.Role) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	return r.WithContext(auth.WithUser(r.Context(), store.User{Email: "a@b", Role: role}, store.Session{CSRFToken: "t"}))
}

func TestChromeProbe_ConnectedFollowsStats(t *testing.T) {
	st := &probeStats{}
	p := NewChromeProbe(st, &fakeAttn{}, 0, time.Now)
	if s := p(probeReq(store.RolePlatformAdmin)); !s.Known || !s.Connected {
		t.Fatalf("want known+connected, got %+v", s)
	}
	st.err = errors.New("down")
	if s := p(probeReq(store.RolePlatformAdmin)); !s.Known || s.Connected {
		t.Fatalf("want known+disconnected, got %+v", s)
	}
}

func TestChromeProbe_NilStatsIsUnknown(t *testing.T) {
	p := NewChromeProbe(nil, &fakeAttn{}, 0, time.Now)
	if s := p(probeReq(store.RolePlatformAdmin)); s.Known {
		t.Fatalf("no source must be unknown, got %+v", s)
	}
}

func TestChromeProbe_BellOnlyWithViewSecurity(t *testing.T) {
	a := &fakeAttn{pending: 2}
	p := NewChromeProbe(&probeStats{}, a, 0, time.Now)
	if s := p(probeReq(store.RoleViewer)); s.ShowBell || a.calls != 0 {
		t.Fatalf("viewer must not see the bell or trigger a query: %+v calls=%d", s, a.calls)
	}
}

func TestChromeProbe_CountsAttention(t *testing.T) {
	p := NewChromeProbe(&probeStats{}, &fakeAttn{pending: 2, alerts: 1}, 0, time.Now)
	if s := p(probeReq(store.RolePlatformAdmin)); !s.ShowBell || s.Attention != 3 {
		t.Fatalf("want bell with 3, got %+v", s)
	}
}

// The list is cut at attentionLimit; the badge must not be.
func TestChromeProbe_CountsPastTheListLimit(t *testing.T) {
	p := NewChromeProbe(&probeStats{}, &fakeAttn{alerts: attentionLimit + 70}, 0, time.Now)
	s := p(probeReq(store.RolePlatformAdmin))
	if s.Attention != attentionLimit+70 || s.Alerts != attentionLimit+70 {
		t.Fatalf("want %d, got %+v", attentionLimit+70, s)
	}
}

func TestChromeProbe_CachesForTTL(t *testing.T) {
	st := &probeStats{}
	now := time.Now()
	p := NewChromeProbe(st, &fakeAttn{}, time.Minute, func() time.Time { return now })
	p(probeReq(store.RolePlatformAdmin))
	p(probeReq(store.RolePlatformAdmin))
	if st.calls != 1 {
		t.Fatalf("calls inside ttl = %d, want 1", st.calls)
	}
	now = now.Add(2 * time.Minute)
	p(probeReq(store.RolePlatformAdmin))
	if st.calls != 2 {
		t.Fatalf("calls after ttl = %d, want 2", st.calls)
	}
}
