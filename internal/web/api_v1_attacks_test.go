package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"haproxy-gui/internal/blocked"
)

func TestAPIBlockedIP_RejectsNonIPAndUnknownIPIs404(t *testing.T) {
	h := &APIV1BlockedIPHandler{Deps: blocked.Deps{Events: blockedEvents{}}}

	bad := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/blocked/x", nil)
	req.SetPathValue("ip", "x")
	h.ServeHTTP(bad, req)
	if bad.Code != http.StatusBadRequest {
		t.Errorf("non-IP: code %d, want 400", bad.Code)
	}

	missing := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/blocked/10.9.9.9", nil)
	req.SetPathValue("ip", "10.9.9.9")
	h.ServeHTTP(missing, req)
	if missing.Code != http.StatusNotFound {
		t.Errorf("unknown IP: code %d, want 404", missing.Code)
	}
}

func TestAPIAttacks_UnknownViewIsNotFound(t *testing.T) {
	h := &APIV1AttacksHandler{Kind: "nope", Events: blockedEvents{}}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/attacks/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("code %d, want 404", rec.Code)
	}
}
