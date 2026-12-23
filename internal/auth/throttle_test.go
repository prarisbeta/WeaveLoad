package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

func attempt(h http.Handler, user, pass, remote, xff string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/auth/login-password", strings.NewReader("username="+user+"&password="+pass))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remote
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func blocked(r *httptest.ResponseRecorder) bool {
	return strings.Contains(r.Header().Get("Location"), "Terlalu+banyak")
}

func TestLoginThrottle(t *testing.T) {
	bad := &fakeAuthenticator{authErr: errors.New("wrong")}
	const proxy = "127.0.0.1:5000"

	t.Run("five wrong passwords lock that client out of that account", func(t *testing.T) {
		h := &PasswordLoginHandler{Auth: bad}
		for i := range 5 {
			if blocked(attempt(h, "admin", "x", proxy, "203.0.113.9")) {
				t.Fatalf("attempt %d blocked too early", i+1)
			}
		}
		r := attempt(h, "ADMIN", "x", proxy, "203.0.113.9")
		if !blocked(r) || r.Header().Get("Retry-After") == "" {
			t.Errorf("6th attempt: %v", r.Header())
		}
		if blocked(attempt(h, "admin", "x", proxy, "203.0.113.10")) {
			t.Error("another client must still be able to try")
		}
	})
	t.Run("one client guessing many accounts", func(t *testing.T) {
		h := &PasswordLoginHandler{Auth: bad}
		for i := range 20 {
			attempt(h, "u"+strings.Repeat("x", i), "x", proxy, "203.0.113.9")
		}
		if !blocked(attempt(h, "fresh", "x", proxy, "203.0.113.9")) {
			t.Error("the address should be locked")
		}
	})
	t.Run("many clients guessing one account", func(t *testing.T) {
		h := &PasswordLoginHandler{Auth: bad}
		for i := range 30 {
			attempt(h, "admin", "x", proxy, "198.51.100."+string(rune('1'+i%9))+string(rune('0'+i/9)))
		}
		if !blocked(attempt(h, "admin", "x", proxy, "203.0.113.200")) {
			t.Error("the account should be locked")
		}
	})
	t.Run("a spoofed header from outside is ignored", func(t *testing.T) {
		h := &PasswordLoginHandler{Auth: bad}
		for i := range 5 {
			attempt(h, "admin", "x", "203.0.113.9:1", "10.0.0."+string(rune('1'+i)))
		}
		if !blocked(attempt(h, "admin", "x", "203.0.113.9:1", "10.0.0.99")) {
			t.Error("the peer address counts, not the header")
		}
	})
	t.Run("only the proxy's own last value counts", func(t *testing.T) {
		h := &PasswordLoginHandler{Auth: bad}
		for i := range 5 {
			attempt(h, "admin", "x", proxy, "10.0.0."+string(rune('1'+i))+", 203.0.113.9")
		}
		if !blocked(attempt(h, "admin", "x", proxy, "203.0.113.9")) {
			t.Error("a client-supplied prefix must not reset the count")
		}
	})
	t.Run("without a client address there is no address-wide lock", func(t *testing.T) {
		h := &PasswordLoginHandler{Auth: bad}
		for i := range 25 {
			attempt(h, "u"+strings.Repeat("x", i), "x", proxy, "")
		}
		if blocked(attempt(h, "admin", "x", proxy, "")) {
			t.Error("everyone behind the proxy would be locked out together")
		}
	})
	t.Run("success clears the count, and the lock expires", func(t *testing.T) {
		now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
		fa := &fakeAuthenticator{authErr: errors.New("wrong"), user: store.User{ID: 1, Enabled: true}}
		h := &PasswordLoginHandler{Auth: fa, Now: func() time.Time { return now }}
		for range 4 {
			attempt(h, "admin", "x", proxy, "203.0.113.9")
		}
		fa.authErr = nil
		attempt(h, "admin", "good", proxy, "203.0.113.9")
		fa.authErr = errors.New("wrong")
		for range 5 {
			if blocked(attempt(h, "admin", "x", proxy, "203.0.113.9")) {
				t.Fatal("success should reset the count")
			}
		}
		if !blocked(attempt(h, "admin", "x", proxy, "203.0.113.9")) {
			t.Fatal("want a lock")
		}
		now = now.Add(16 * time.Minute)
		if blocked(attempt(h, "admin", "x", proxy, "203.0.113.9")) {
			t.Error("the lock should have expired")
		}
	})
}
