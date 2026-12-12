// Package actionlink issues one-time links that let an operator revert or
// decide a policy action from a notification. A link holds no authority by
// itself: the page it opens still needs a logged-in user with the right role
// and a CSRF token, and the action runs through the policy engine.
package actionlink

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"haproxy-gui/internal/store"
)

// Kinds a link can carry.
const (
	KindRevert  = "revert"  // undo an executed block
	KindApprove = "approve" // approve a pending proposal
	KindReject  = "reject"  // reject a pending proposal
)

// Store is the slice of *store.Store the links need.
type Store interface {
	CreateActionLink(hash, kind, actionID string, expires time.Time) error
	PeekActionLink(hash string, now time.Time) (kind, actionID string, err error)
	RedeemActionLink(hash string, now time.Time) (kind, actionID string, err error)
}

var _ Store = (*store.Store)(nil)

// Links issues and redeems action links.
type Links struct {
	Store Store
	// Now defaults to time.Now; overridable for tests.
	Now func() time.Time
}

func (l *Links) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Issue returns a new token for kind and actionID that lives for ttl. The
// token is 32 random bytes, base64url encoded; only its hash is stored.
func (l *Links) Issue(kind, actionID string, ttl time.Duration) (string, error) {
	switch kind {
	case KindRevert, KindApprove, KindReject:
	default:
		return "", fmt.Errorf("unknown action link kind %q", kind)
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		return "", fmt.Errorf("link ttl %s out of range", ttl)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	if err := l.Store.CreateActionLink(Hash(token), kind, actionID, l.now().Add(ttl)); err != nil {
		return "", err
	}
	return token, nil
}

// Peek reads a link without using it, for the confirmation page.
func (l *Links) Peek(token string) (kind, actionID string, err error) {
	return l.Store.PeekActionLink(Hash(token), l.now())
}

// Redeem uses a link. It works once.
func (l *Links) Redeem(token string) (kind, actionID string, err error) {
	return l.Store.RedeemActionLink(Hash(token), l.now())
}

// Hash is the form a token is stored in.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
