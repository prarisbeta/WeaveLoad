package web

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/store"
)

type blockedEvents struct{}

func (blockedEvents) ListSecurityEvents(f store.SecurityFilter) ([]store.SecurityEvent, int, error) {
	if f.Rule != blocked.SourceTrap {
		return nil, 0, nil
	}
	return []store.SecurityEvent{{
		Rule: blocked.SourceTrap, SubjectType: "ip", Subject: "198.51.100.7", Count: 3,
		FirstSeen: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC),
		Evidence: map[string]any{"frontend": "fe_web"},
	}}, 1, nil
}

func blockedRequest(target string) *httptest.ResponseRecorder {
	h := &APIV1BlockedHandler{Deps: blocked.Deps{Events: blockedEvents{}}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestAPIBlocked_CSVAndNDJSON(t *testing.T) {
	csvRec := blockedRequest("/api/v1/blocked?format=csv")
	rows, err := csv.NewReader(strings.NewReader(csvRec.Body.String())).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][0] != "198.51.100.7" || rows[1][2] != "fe_web" {
		t.Fatalf("csv rows = %v err=%v", rows, err)
	}
	if ct := csvRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content type %q", ct)
	}

	nd := blockedRequest("/api/v1/blocked?format=ndjson")
	line := strings.TrimSpace(nd.Body.String())
	var e blocked.Entry
	if err := json.Unmarshal([]byte(line), &e); err != nil || e.Target != "198.51.100.7" {
		t.Errorf("ndjson line = %q err=%v", line, err)
	}
}

func TestAPIBlocked_RejectsBadFilters(t *testing.T) {
	for _, target := range []string{"/api/v1/blocked?source=nope", "/api/v1/blocked?format=xml", "/api/v1/blocked?since=99y"} {
		if rec := blockedRequest(target); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code %d, want 400", target, rec.Code)
		}
	}
}

type oneBlocked struct{}

func (oneBlocked) Lines() ([]string, error) { return []string{"203.0.113.9"}, nil }
func (oneBlocked) ListBlockProofs() (map[string]store.BlockProof, error) {
	return map[string]store.BlockProof{"203.0.113.9": {Status: "leak", Detail: "https_in: lolos", CheckedAt: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}}, nil
}

func TestAPIBlocked_CarriesProof(t *testing.T) {
	get := func(format string) string {
		h := &APIV1BlockedHandler{Deps: blocked.Deps{Blocklist: oneBlocked{}, Proofs: oneBlocked{}}}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/blocked?format="+format, nil))
		return rec.Body.String()
	}
	rows, err := csv.NewReader(strings.NewReader(get("csv"))).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	if head := strings.Join(rows[0], ","); head != "target,sources,frontend,host,reason,denied,first_seen,last_seen,expires_at,enforced,proof_status,proof_checked_at" {
		t.Errorf("header = %s", head)
	}
	if r := rows[1]; r[9] != "false" || r[10] != "leak" || r[11] != "2026-12-23T10:00:00Z" {
		t.Errorf("row = %v", r)
	}
	if body := get("json"); !strings.Contains(body, `"proof_status":"leak"`) || !strings.Contains(body, `"proof_checked_at":"2026-12-23T10:00:00Z"`) {
		t.Errorf("json = %s", body)
	}
}
