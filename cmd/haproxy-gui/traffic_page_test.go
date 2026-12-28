package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
	"haproxy-gui/internal/web"
)

func TestTrafficPage_NoLog(t *testing.T) {
	h := &web.TrafficHandler{LogPath: "no-such.log", Templates: realTemplates(t)}
	req := httptest.NewRequest(http.MethodGet, "/traffic", nil)
	req = req.WithContext(auth.WithUser(req.Context(), store.User{Email: "a@b.id", Role: store.RoleViewer}, store.Session{}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "Log belum bisa dibaca") || strings.Contains(body, `class="kpi-card"`) {
		t.Fatalf("missing log must say so and show no figures:\n%s", body)
	}
}

func TestLayout_SearchOnlyWithLogAccess(t *testing.T) {
	h := &web.TrafficHandler{LogPath: "no-such.log", Templates: realTemplates(t)}
	for role, want := range map[store.Role]bool{store.RoleViewer: false, store.RolePlatformAdmin: true} {
		req := httptest.NewRequest(http.MethodGet, "/traffic", nil)
		req = req.WithContext(auth.WithUser(req.Context(), store.User{Email: "a@b.id", Role: role}, store.Session{}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := strings.Contains(rec.Body.String(), `action="/search"`); got != want {
			t.Errorf("%s: search form present = %v, want %v", role, got, want)
		}
	}
}
