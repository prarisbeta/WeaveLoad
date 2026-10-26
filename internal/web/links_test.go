package web

import (
	"bytes"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

func TestIPTemplateFuncWritesMappedAddressAsIPv4(t *testing.T) {
	tpl := template.Must(template.New("t").Funcs(TemplateFuncs()).Parse(`{{ip .A}}|{{ip .B}}|{{ip .C}}`))
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, map[string]string{"A": "::ffff:18.141.238.237", "B": "be_oms/node01", "C": "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "18.141.238.237|be_oms/node01|2001:db8::1" {
		t.Errorf("rendered %q", got)
	}
}

func TestQueueReleaseIPAction_ClearsTheIPv4Key(t *testing.T) {
	rt := &fakeQueueRuntime{}
	h := &QueueReleaseIPAction{Runtime: rt, Audit: &fakeAudit{}}
	form := url.Values{"pool": {"oms_cni"}, "ip": {"::ffff:203.0.113.5"}}
	req := httptest.NewRequest(http.MethodPost, "/api/queue/release-ip", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(httptest.NewRecorder(), req)
	// The stick tables are "type ip": they hold the client as plain IPv4.
	if rt.clearedKey != "203.0.113.5" {
		t.Errorf("cleared key = %q, want 203.0.113.5", rt.clearedKey)
	}
}

func escalate(t *testing.T, st *store.Store, id int64) *httptest.ResponseRecorder {
	t.Helper()
	h := &SecurityEventStatusAction{Store: st, Audit: st}
	req := httptest.NewRequest(http.MethodPost, "/api/security/events/x/status", strings.NewReader("status=escalated"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	req = withUser(req, store.User{Email: "a@x.id", Role: store.RoleSecurityAdmin})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEscalateCreatesThenJoinsIncident(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now()
	ids := make([]int64, 2)
	for i, fp := range []string{"fp-a", "fp-b"} {
		ids[i], _, err = st.UpsertSecurityEvent(store.SecurityEvent{
			Fingerprint: fp, Rule: "brute_force", Severity: "high", SubjectType: "ip", Subject: "203.0.113.9",
			FirstSeen: now, LastSeen: now, Count: 5,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	rec := escalate(t, st, ids[0])
	loc := rec.Header().Get("HX-Redirect")
	if rec.Code != http.StatusOK || !strings.HasPrefix(loc, "/incidents/") {
		t.Fatalf("code %d redirect %q, want a redirect to the new incident", rec.Code, loc)
	}
	ev, _ := st.GetSecurityEvent(ids[0])
	if ev.IncidentID == nil || ev.Status != "escalated" {
		t.Fatalf("event = %+v, want escalated and linked", ev)
	}

	// A second event against the same IP joins that incident instead of opening another.
	rec = escalate(t, st, ids[1])
	if got := rec.Header().Get("HX-Redirect"); got != loc {
		t.Errorf("second escalation redirect %q, want the same incident %q", got, loc)
	}
	ev2, _ := st.GetSecurityEvent(ids[1])
	if ev2.IncidentID == nil || *ev2.IncidentID != *ev.IncidentID {
		t.Errorf("second event incident = %v, want %d", ev2.IncidentID, *ev.IncidentID)
	}
}
