package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/actionlink"
	"haproxy-gui/internal/auth"
	"haproxy-gui/internal/store"
)

// memLinks is an in-memory stand-in for the action link table.
type memLinks struct{ rows map[string]string }

func (m *memLinks) CreateActionLink(hash, kind, id string, exp time.Time) error {
	m.rows[hash] = kind + "|" + id
	return nil
}
func (m *memLinks) PeekActionLink(hash string, _ time.Time) (string, string, error) {
	v, ok := m.rows[hash]
	if !ok {
		return "", "", store.ErrActionLinkUnusable
	}
	k, id, _ := strings.Cut(v, "|")
	return k, id, nil
}
func (m *memLinks) RedeemActionLink(hash string, now time.Time) (string, string, error) {
	k, id, err := m.PeekActionLink(hash, now)
	if err == nil {
		delete(m.rows, hash)
	}
	return k, id, err
}

// revertRecorder records the one call the page may make.
type revertRecorder struct {
	PolicyEngine
	reverted []int64
}

func (r *revertRecorder) Revert(id int64, _ string) error {
	r.reverted = append(r.reverted, id)
	return nil
}

func linkRequest(method, token string) *http.Request {
	req := httptest.NewRequest(method, "/a/"+token, nil)
	req.SetPathValue("token", token)
	return req.WithContext(auth.WithUser(req.Context(),
		store.User{Email: "op@cni.net.id", Role: store.RolePlatformAdmin}, store.Session{CSRFToken: "t"}))
}

func TestActionLinkGET_DoesNotExecute(t *testing.T) {
	ms := &memLinks{rows: map[string]string{}}
	links := &actionlink.Links{Store: ms}
	tok, err := links.Issue(actionlink.KindRevert, "42", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	eng := &revertRecorder{}
	h := &ActionLinkPage{Links: links, Engine: eng}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, linkRequest(http.MethodGet, tok))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="csrf_token"`) {
		t.Fatalf("GET page: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(eng.reverted) != 0 {
		t.Fatal("GET executed the action; only POST may")
	}
	// the link still works afterwards, because GET did not consume it
	post := httptest.NewRecorder()
	h.ServeHTTP(post, linkRequest(http.MethodPost, tok))
	if len(eng.reverted) != 1 || eng.reverted[0] != 42 {
		t.Errorf("POST did not revert action 42: %v", eng.reverted)
	}
}
