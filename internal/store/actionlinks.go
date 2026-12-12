package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// migrateActionLinks creates the table of one-time action links. Only the
// SHA-256 hash of each token is stored, never the token itself.
func (s *Store) migrateActionLinks() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS action_links (
		hash       TEXT PRIMARY KEY,
		kind       TEXT NOT NULL,
		action_id  TEXT NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at    TIMESTAMP
	)`)
	if err != nil {
		return fmt.Errorf("create action_links: %w", err)
	}
	return nil
}

// ErrActionLinkUnusable means the link is unknown, expired or already used.
var ErrActionLinkUnusable = errors.New("tautan tidak berlaku, sudah dipakai, atau kedaluwarsa")

// CreateActionLink stores a link by its hash.
func (s *Store) CreateActionLink(hash, kind, actionID string, expires time.Time) error {
	_, err := s.db.Exec(`INSERT INTO action_links(hash, kind, action_id, expires_at) VALUES(?,?,?,?)`,
		hash, kind, actionID, expires.UTC())
	return err
}

// PeekActionLink reads a live link without using it.
func (s *Store) PeekActionLink(hash string, now time.Time) (kind, actionID string, err error) {
	err = s.db.QueryRow(`SELECT kind, action_id FROM action_links
		WHERE hash = ? AND used_at IS NULL AND expires_at > ?`, hash, now.UTC()).Scan(&kind, &actionID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrActionLinkUnusable
	}
	return kind, actionID, err
}

// RedeemActionLink marks a live link used and returns it. A second call with
// the same hash fails, so a link works once.
func (s *Store) RedeemActionLink(hash string, now time.Time) (kind, actionID string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	err = tx.QueryRow(`SELECT kind, action_id FROM action_links
		WHERE hash = ? AND used_at IS NULL AND expires_at > ?`, hash, now.UTC()).Scan(&kind, &actionID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrActionLinkUnusable
	}
	if err != nil {
		return "", "", err
	}
	res, err := tx.Exec(`UPDATE action_links SET used_at = ? WHERE hash = ? AND used_at IS NULL`, now.UTC(), hash)
	if err != nil {
		return "", "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", "", ErrActionLinkUnusable
	}
	return kind, actionID, tx.Commit()
}
