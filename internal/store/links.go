package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// migrateLinks adds the columns that tie alerts and policy actions to the
// security event and incident they belong to. Each column is added only when
// missing, so the migration is idempotent on every start.
func (s *Store) migrateLinks() error {
	cols := []struct{ table, column, decl string }{
		{"alerts", "event_id", "INTEGER"},
		{"alerts", "policy_action_id", "INTEGER"},
		{"alerts", "incident_id", "INTEGER"},
		{"alerts", "fingerprint", "TEXT NOT NULL DEFAULT ''"},
		{"policy_actions", "event_id", "INTEGER"},
		{"policy_actions", "incident_id", "INTEGER"},
	}
	for _, c := range cols {
		has, err := s.hasColumn(c.table, c.column)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		if _, err := s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, c.table, c.column, c.decl)); err != nil {
			return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
		}
	}
	for _, q := range []string{
		`CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_policy ON alerts(policy_action_id)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_event ON policy_actions(event_id)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_incident ON policy_actions(incident_id)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("create link index: %w", err)
		}
	}
	return nil
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, fmt.Errorf("inspect %s columns: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// nullID stores 0 as NULL, so "no link" never points at a row.
func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

// UpsertAlert records a once per Fingerprint: when an alert with the same
// non-empty fingerprint already exists, in any status, it is returned
// unchanged with created=false. That makes "raise an alert for this event"
// safe to call on every detection tick, and an acknowledged alert stays
// acknowledged instead of coming back. An empty fingerprint always inserts.
func (s *Store) UpsertAlert(a Alert) (Alert, bool, error) {
	if a.Fingerprint != "" {
		existing, err := s.alertByFingerprint(a.Fingerprint)
		if err == nil {
			return existing, false, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return Alert{}, false, err
		}
	}
	if a.Severity == "" {
		a.Severity = "medium"
	}
	res, err := s.db.Exec(
		`INSERT INTO alerts (rule, severity, subject, message, status, event_id, policy_action_id, incident_id, fingerprint)
		 VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
		a.Rule, a.Severity, a.Subject, a.Message, nullID(a.EventID), nullID(a.PolicyActionID), nullID(a.IncidentID), a.Fingerprint,
	)
	if err != nil {
		return Alert{}, false, fmt.Errorf("insert alert: %w", err)
	}
	a.ID, _ = res.LastInsertId()
	a.Status, a.CreatedAt = "active", time.Now()
	return a, true, nil
}

func (s *Store) alertByFingerprint(fp string) (Alert, error) {
	rows, err := s.queryAlerts(`WHERE fingerprint = ? ORDER BY id DESC LIMIT 1`, fp)
	if err != nil {
		return Alert{}, err
	}
	if len(rows) == 0 {
		return Alert{}, ErrNotFound
	}
	return rows[0], nil
}

// AckAlertsForPolicyAction acknowledges every active alert about one policy
// action, so deciding on /policy also clears the matching alerts.
func (s *Store) AckAlertsForPolicyAction(policyActionID int64, by string) error {
	_, err := s.db.Exec(`UPDATE alerts SET status = 'acked', acked_at = ?, acked_by = ? WHERE policy_action_id = ? AND status = 'active'`,
		time.Now().UTC().Format(time.RFC3339), by, policyActionID)
	if err != nil {
		return fmt.Errorf("ack alerts for policy action %d: %w", policyActionID, err)
	}
	return nil
}

// ListAlertsForIncident returns alerts linked to the incident directly or
// through one of its events or policy actions, newest first.
func (s *Store) ListAlertsForIncident(incidentID int64) ([]Alert, error) {
	return s.queryAlerts(`WHERE incident_id = ?
		OR event_id IN (SELECT id FROM security_events WHERE incident_id = ?)
		OR policy_action_id IN (SELECT id FROM policy_actions WHERE incident_id = ?
			OR event_id IN (SELECT id FROM security_events WHERE incident_id = ?))
		ORDER BY id DESC LIMIT 200`, incidentID, incidentID, incidentID, incidentID)
}

// ListPolicyActionsForIncident returns policy actions linked to the incident
// directly or through one of its events, newest first.
func (s *Store) ListPolicyActionsForIncident(incidentID int64) ([]PolicyAction, error) {
	rows, err := s.db.Query(`SELECT `+policyCols+` FROM policy_actions
		WHERE incident_id = ? OR event_id IN (SELECT id FROM security_events WHERE incident_id = ?)
		ORDER BY id DESC LIMIT 200`, incidentID, incidentID)
	if err != nil {
		return nil, fmt.Errorf("list policy actions for incident: %w", err)
	}
	defer rows.Close()
	var out []PolicyAction
	for rows.Next() {
		a, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LinkAlertToPolicyAction ties an existing alert (an AI proposal) to the
// policy action it led to, so deciding the action also clears the alert.
func (s *Store) LinkAlertToPolicyAction(alertID, policyActionID int64) error {
	_, err := s.db.Exec(`UPDATE alerts SET policy_action_id = ? WHERE id = ?`, nullID(policyActionID), alertID)
	if err != nil {
		return fmt.Errorf("link alert %d to policy action: %w", alertID, err)
	}
	return nil
}

// SetPolicyActionIncident links a policy action to an incident.
func (s *Store) SetPolicyActionIncident(policyActionID, incidentID int64) error {
	_, err := s.db.Exec(`UPDATE policy_actions SET incident_id = ? WHERE id = ?`, nullID(incidentID), policyActionID)
	if err != nil {
		return fmt.Errorf("link policy action %d to incident: %w", policyActionID, err)
	}
	return nil
}

// FindOpenIncidentForSubject returns the newest incident still being worked
// (open or investigating) that holds an event against subject, or
// ErrNotFound.
func (s *Store) FindOpenIncidentForSubject(subject string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT i.id FROM incidents i JOIN security_events e ON e.incident_id = i.id
		WHERE e.subject = ? AND i.status IN ('open','investigating') ORDER BY i.id DESC LIMIT 1`, subject).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("find open incident for %s: %w", subject, err)
	}
	return id, nil
}

// mappedForms returns target and, for a plain IPv4 address, its IPv4-mapped
// IPv6 spelling, so rows stored either way are found.
func mappedForms(target string) []string {
	out := []string{target}
	if strings.Count(target, ".") == 3 && !strings.Contains(target, ":") {
		out = append(out, "::ffff:"+target)
	}
	if strings.HasPrefix(strings.ToLower(target), "::ffff:") && strings.Count(target, ".") == 3 {
		out = append(out, target[len("::ffff:"):])
	}
	return out
}
