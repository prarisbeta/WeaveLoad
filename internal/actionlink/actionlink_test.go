package actionlink

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type memStore struct {
	rows map[string]row
}

type row struct {
	kind, id string
	exp      time.Time
	used     bool
}

var errGone = errors.New("unusable")

func (m *memStore) CreateActionLink(hash, kind, id string, exp time.Time) error {
	m.rows[hash] = row{kind: kind, id: id, exp: exp}
	return nil
}
func (m *memStore) PeekActionLink(hash string, now time.Time) (string, string, error) {
	r, ok := m.rows[hash]
	if !ok || r.used || !now.Before(r.exp) {
		return "", "", errGone
	}
	return r.kind, r.id, nil
}
func (m *memStore) RedeemActionLink(hash string, now time.Time) (string, string, error) {
	k, id, err := m.PeekActionLink(hash, now)
	if err != nil {
		return "", "", err
	}
	r := m.rows[hash]
	r.used = true
	m.rows[hash] = r
	return k, id, nil
}

func TestActionLink_OneTimeAndExpires(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ms := &memStore{rows: map[string]row{}}
	l := &Links{Store: ms, Now: func() time.Time { return now }}

	tok, err := l.Issue(KindRevert, "7", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if kind, id, err := l.Peek(tok); err != nil || kind != KindRevert || id != "7" {
		t.Fatalf("peek = %s %s %v", kind, id, err)
	}
	if _, _, err := l.Redeem(tok); err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if _, _, err := l.Redeem(tok); err == nil {
		t.Error("second redeem succeeded; a link must work once")
	}

	tok2, _ := l.Issue(KindApprove, "8", time.Hour)
	now = now.Add(2 * time.Hour)
	if _, _, err := l.Redeem(tok2); err == nil {
		t.Error("expired link redeemed")
	}
}

func TestActionLink_StoresHashOnly(t *testing.T) {
	ms := &memStore{rows: map[string]row{}}
	l := &Links{Store: ms}
	tok, err := l.Issue(KindReject, "9", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for hash := range ms.rows {
		if strings.Contains(tok, hash) || hash == tok || hash != Hash(tok) {
			t.Errorf("store key %q is not the hash of the token", hash)
		}
	}
	if len(tok) < 40 {
		t.Errorf("token too short: %d chars", len(tok))
	}
}

func TestActionLink_RejectsBadKindAndTTL(t *testing.T) {
	l := &Links{Store: &memStore{rows: map[string]row{}}}
	if _, err := l.Issue("delete", "1", time.Hour); err == nil {
		t.Error("unknown kind accepted")
	}
	if _, err := l.Issue(KindRevert, "1", 48*time.Hour); err == nil {
		t.Error("ttl over 24h accepted")
	}
}
