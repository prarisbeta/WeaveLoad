package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"haproxy-gui/internal/store"
)

const (
	twoFactorTTL         = 5 * time.Minute
	twoFactorMaxAttempts = 5
)

// twoFactorTickets remembers, for a few minutes, that a password was already
// accepted. The second login step sends the random ticket plus the 2FA code,
// so the password never has to be written back into the page. Tickets live in
// memory only: a restart makes people sign in again, which is fine.
type twoFactorTickets struct {
	mu      sync.Mutex
	pending map[string]*pendingTwoFactor
}

type pendingTwoFactor struct {
	user     store.User
	expires  time.Time
	attempts int
}

// issue stores user and returns the ticket to put in the second-step form.
func (t *twoFactorTickets) issue(u store.User, now time.Time) (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(raw[:])
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pending == nil {
		t.pending = make(map[string]*pendingTwoFactor)
	}
	for k, p := range t.pending { // drop expired tickets as we go
		if now.After(p.expires) {
			delete(t.pending, k)
		}
	}
	t.pending[ticket] = &pendingTwoFactor{user: u, expires: now.Add(twoFactorTTL)}
	return ticket, nil
}

// lookup returns the user behind a live ticket.
func (t *twoFactorTickets) lookup(ticket string, now time.Time) (store.User, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.pending[ticket]
	if !ok || now.After(p.expires) {
		delete(t.pending, ticket)
		return store.User{}, false
	}
	return p.user, true
}

// fail counts a wrong code; after twoFactorMaxAttempts the ticket is gone.
func (t *twoFactorTickets) fail(ticket string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.pending[ticket]; ok {
		p.attempts++
		if p.attempts >= twoFactorMaxAttempts {
			delete(t.pending, ticket)
		}
	}
}

// drop removes a ticket once its login succeeded.
func (t *twoFactorTickets) drop(ticket string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, ticket)
}
