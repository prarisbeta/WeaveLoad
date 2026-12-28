package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

func TestSearchHandler(t *testing.T) {
	h := &SearchHandler{Sites: func() ([]string, error) { return []string{"a.id"}, nil }}
	for _, c := range []struct {
		q    string
		role store.Role
		want string
	}{
		{"203.0.113.9", store.RolePlatformAdmin, "/security/ip/203.0.113.9"},
		{"::ffff:203.0.113.9", store.RolePlatformAdmin, "/security/ip/203.0.113.9"},
		{"203.0.113.9", store.RoleViewer, "/logs?q=203.0.113.9"}, // no view_security
		{"A.id", store.RoleViewer, "/traffic?site=a.id"},
		{"//evil.example", store.RoleViewer, "/logs?q=%2F%2Fevil.example"},
		{"a b&range=9", store.RoleViewer, "/logs?q=a+b%26range%3D9"},
		{"fe80::1%../../x", store.RolePlatformAdmin, "/logs?q=fe80%3A%3A1%25..%2F..%2Fx"},
		{"", store.RoleViewer, "/logs"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(c.q), nil)
		req = req.WithContext(auth.WithUser(req.Context(), store.User{Role: c.role}, store.Session{}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != c.want {
			t.Errorf("%q as %s: %d %q, want 303 %q", c.q, c.role, rec.Code, rec.Header().Get("Location"), c.want)
		}
	}
}
