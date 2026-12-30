package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

// A device on the VPN reaches the server itself, so only those who manage
// users may list, add or revoke one.
func TestVPNRoutes_NeedManageUsers(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "gui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u, err := db.CreateUser("viewer@cni.net.id", "Viewer", store.RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.CreateSession(u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mux := buildRoutes(routeDeps{store: db, templates: realTemplates(t)})
	for _, rt := range [][2]string{{"GET", "/vpn"}, {"POST", "/api/vpn/add"}, {"POST", "/api/vpn/remove"}} {
		req := httptest.NewRequest(rt[0], rt[1], nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: session.ID})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", rt[0], rt[1], rec.Code)
		}
	}
}
