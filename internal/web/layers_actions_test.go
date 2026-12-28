package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"haproxy-gui/internal/cfgfile"
	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/store"
)

const layersCfg = "frontend http_in\n    bind :80\n    default_backend web\n\nbackend web\n    balance roundrobin\n    server a 10.0.0.2:80 check\n"

type noAudit struct{}

func (noAudit) Record(store.AuditEntry) error { return nil }

func layersService(active string) (*PoolService, *fakeConfigStore) {
	cfg := &fakeConfigStore{
		active:      active,
		validateRes: cfgfile.ValidateResult{OK: true},
		applyRes:    cfgfile.ApplyResult{OK: true},
	}
	return &PoolService{Config: cfg, Audit: noAudit{}}, cfg
}

func post(h http.Handler) {
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/x", nil))
}

func TestLayersEnableAndDisable(t *testing.T) {
	active, _ := haproxycfg.EnsureServerStatePersistence(layersCfg)
	svc, cfg := layersService(active)
	post(&LayersEnable{svc})
	if len(cfg.savedDrafts) != 1 || !haproxycfg.HasLayerMarks(cfg.savedDrafts[0]) {
		t.Fatalf("enable: %v", cfg.savedDrafts)
	}

	cfg.active = cfg.savedDrafts[0]
	post(&LayersEnable{svc})
	if len(cfg.savedDrafts) != 1 {
		t.Fatal("second enable applied again")
	}

	post(&LayersDisable{svc})
	if len(cfg.savedDrafts) != 2 || cfg.savedDrafts[1] != active {
		t.Fatalf("disable did not restore the text: %q", cfg.savedDrafts[len(cfg.savedDrafts)-1])
	}
}

func TestLayersStayAfterRateLimitChange(t *testing.T) {
	active, _ := haproxycfg.EnsureServerStatePersistence(layersCfg)
	marked, err := haproxycfg.EnsureLayerMarks(active, []string{"http_in"})
	if err != nil {
		t.Fatal(err)
	}
	svc, cfg := layersService(marked)
	updated, _, err := haproxycfg.SetRateLimit(marked, "web", haproxycfg.RateLimitSpec{RPS: 20, Action: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, fail := svc.applyConfig(httptest.NewRequest(http.MethodPost, "/x", nil), "a", "web", "l", updated); !ok || fail != nil {
		t.Fatalf("apply: %v %v", ok, fail)
	}
	if got := cfg.savedDrafts[0]; !strings.Contains(got, "str(lim)") || !strings.Contains(got, "log-format ") {
		t.Fatalf("new rule not marked:\n%s", got)
	}
}
