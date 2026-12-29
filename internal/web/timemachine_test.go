package web

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/timemachine"
)

type tmConfig struct{ ConfigStore }

func (tmConfig) Active() (string, error) {
	return "backend web\n    server s1 10.0.0.1:80\n", nil
}

type tmAudit struct{}

func (tmAudit) ListAudit(store.AuditFilter) ([]store.AuditEntry, error) { return nil, nil }

type tmFacts struct{}

func (tmFacts) Suspicious(string) bool { return false }
func (tmFacts) Country(string) string  { return "" }

func newTimeMachine(t *testing.T) *TimeMachine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "haproxy.log")
	var b strings.Builder
	for i := 0; i < 6; i++ {
		b.WriteString(`192.0.2.1:5 [01/Dec/2026:10:00:00.000] https_in~ web/s1 0/0/0/1/1 200 10 - - --NI 1/1/0/0/0 0/0 {a.id} "GET / HTTP/1.1"` + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	tpl := template.Must(template.New("").Funcs(TemplateFuncs()).ParseFS(os.DirFS("../../cmd/haproxy-gui"), "templates/*.html"))
	return &TimeMachine{
		Runner:    &timemachine.Runner{LogPath: path, Facts: tmFacts{}},
		Service:   &PoolService{Config: tmConfig{}},
		Audit:     tmAudit{},
		Templates: tpl,
	}
}

func tmRequest(method, target string, role store.Role, form url.Values) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r.WithContext(auth.WithUser(r.Context(), store.User{Role: role}, store.Session{CSRFToken: "tok"}))
}

func tmStart(t *testing.T, h *TimeMachine, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.Start(w, tmRequest(http.MethodPost, "/api/simulate", store.RoleSuperAdmin, form))
	return w
}

func tmShow(t *testing.T, h *TimeMachine, role store.Role, location string) string {
	t.Helper()
	id := location[strings.Index(location, "=")+1:]
	for i := 0; i < 500; i++ {
		if j, _ := h.Runner.Get(id); j.State != timemachine.StateRunning {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	w := httptest.NewRecorder()
	h.Page(w, tmRequest(http.MethodGet, location, role, nil))
	return w.Body.String()
}

func rateForm(pool, rps string) url.Values {
	return url.Values{"kind": {"rate"}, "pool": {pool}, "rps": {rps}}
}

func TestSimulatePostStarts(t *testing.T) {
	h := newTimeMachine(t)
	w := tmStart(t, h, rateForm("web", "2"))
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/security/simulate?id=") {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
	body := tmShow(t, h, store.RoleSuperAdmin, w.Header().Get("Location"))
	for _, want := range []string{"192.0.2.1", "/pools/web?", "<rect", "Akurasi belum bisa dinilai"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, `style="`) {
		t.Error("inline style breaks the CSP")
	}
}

func TestSimulateBusy409(t *testing.T) {
	h := newTimeMachine(t)
	release := make(chan struct{})
	defer close(release)
	h.Runner.HostMap = func() map[string]bool { <-release; return nil }
	tmStart(t, h, rateForm("web", "2"))
	if w := tmStart(t, h, rateForm("web", "2")); w.Code != http.StatusConflict {
		t.Fatalf("status %d", w.Code)
	}
}

func TestSimulateRejectsBadInput(t *testing.T) {
	h := newTimeMachine(t)
	for name, form := range map[string]url.Values{
		"rps":    rateForm("web", "0"),
		"pool":   rateForm("nope", "2"),
		"cidr":   {"kind": {"block"}, "ips": {"10.0.0.0/99"}},
		"no ips": {"kind": {"block"}},
		"range":  {"kind": {"rate"}, "pool": {"web"}, "rps": {"2"}, "since": {"2026-12-02"}, "until": {"2026-12-01"}},
		"kind":   {"kind": {"x"}},
	} {
		if w := tmStart(t, h, form); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, w.Code)
		}
	}
}

func TestSimulateEmptyShowsNoData(t *testing.T) {
	h := newTimeMachine(t)
	form := rateForm("web", "2")
	form.Set("since", "2030-01-01")
	body := tmShow(t, h, store.RoleSuperAdmin, tmStart(t, h, form).Header().Get("Location"))
	if !strings.Contains(body, "Tidak ada data") {
		t.Fatal("empty result must say so")
	}
}

func TestSimulateDetect(t *testing.T) {
	h := newTimeMachine(t)
	if w := tmStart(t, h, url.Values{"kind": {"detect"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("no date: %d", w.Code)
	}
	w := tmStart(t, h, url.Values{"kind": {"detect"}, "since": {"2026-12-01"}, "t_HTTPAbuseBurstCount": {"3"}})
	if body := tmShow(t, h, store.RoleViewer, w.Header().Get("Location")); !strings.Contains(body, "temuan") || !strings.Contains(body, "192.0.2.1") {
		t.Fatal("no detection shown")
	}
}

func TestTerapkanHidden(t *testing.T) {
	h := newTimeMachine(t)
	loc := tmStart(t, h, rateForm("web", "2")).Header().Get("Location")
	if body := tmShow(t, h, store.RoleViewer, loc); strings.Contains(body, "/pools/web?") {
		t.Error("viewer sees Terapkan")
	}
	loc = tmStart(t, h, url.Values{"kind": {"block"}, "ips": {"0.0.0.0/0"}}).Header().Get("Location")
	body := tmShow(t, h, store.RoleViewer, loc)
	if strings.Contains(body, "/security/ip/") {
		t.Error("viewer sees the propose link")
	}
}

func TestSimulateEmptyDetect(t *testing.T) {
	h := newTimeMachine(t)
	w := tmStart(t, h, url.Values{"kind": {"detect"}, "since": {"2030-01-01"}})
	body := tmShow(t, h, store.RoleSuperAdmin, w.Header().Get("Location"))
	if !strings.Contains(body, "Tidak ada data") {
		t.Fatal("an empty day must not look clean")
	}
}

func TestSimulateApplyKeepsCloudflare(t *testing.T) {
	h := newTimeMachine(t)
	form := rateForm("web", "2")
	form.Set("ignore_cf", "1")
	body := tmShow(t, h, store.RoleSuperAdmin, tmStart(t, h, form).Header().Get("Location"))
	if !strings.Contains(body, "ignore_cf=1") {
		t.Fatal("Terapkan drops ignore_cf")
	}
}

type tmOldRule struct{ ConfigStore }

func (tmOldRule) Active() (string, error) {
	return "backend web\n    # haproxy-gui:rate-limit rps=2 action=deny\n    stick-table type ip size 100k expire 30s store http_req_rate(10s)\n    server s1 10.0.0.1:80\n", nil
}

func TestSimulateWarnsOldRuleSkipsIPv6(t *testing.T) {
	h := newTimeMachine(t)
	h.Service.Config = tmOldRule{}
	w := tmStart(t, h, rateForm("web", "2"))
	if body := tmShow(t, h, store.RoleSuperAdmin, w.Header().Get("Location")); !strings.Contains(body, "belum membatasi IPv6") {
		t.Fatal("no warning about the rule in force")
	}
}
