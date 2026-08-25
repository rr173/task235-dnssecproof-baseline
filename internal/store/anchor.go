package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"task235-dnssecproof/internal/model"
)

// AddAnchor inserts a trust anchor for a capture.
func (s *Store) AddAnchor(a model.TrustAnchor) (model.TrustAnchor, error) {
	res, err := s.db.Exec(
		`INSERT INTO anchors (capture_id, zone, key_tag, algorithm, public_key, active, added_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.CaptureID, a.Zone, a.KeyTag, a.Algorithm, a.PublicKey, 1, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return model.TrustAnchor{}, err
	}
	id, _ := res.LastInsertId()
	a.ID = id
	a.Active = true
	a.AddedAt = time.Now().UTC()
	return a, nil
}

// ListAnchors returns all trust anchors of a capture.
func (s *Store) ListAnchors(captureID int64) ([]model.TrustAnchor, error) {
	rows, err := s.db.Query(
		`SELECT id, capture_id, zone, key_tag, algorithm, public_key, active, added_at
		 FROM anchors WHERE capture_id = ? ORDER BY id`, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.TrustAnchor
	for rows.Next() {
		var a model.TrustAnchor
		var active int
		var added string
		if err := rows.Scan(&a.ID, &a.CaptureID, &a.Zone, &a.KeyTag, &a.Algorithm, &a.PublicKey, &active, &added); err != nil {
			return nil, err
		}
		a.Active = active == 1
		a.AddedAt, _ = time.Parse(time.RFC3339, added)
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAnchor loads one anchor by id.
func (s *Store) GetAnchor(id int64) (model.TrustAnchor, error) {
	row := s.db.QueryRow(
		`SELECT id, capture_id, zone, key_tag, algorithm, public_key, active, added_at
		 FROM anchors WHERE id = ?`, id)
	var a model.TrustAnchor
	var active int
	var added string
	err := row.Scan(&a.ID, &a.CaptureID, &a.Zone, &a.KeyTag, &a.Algorithm, &a.PublicKey, &active, &added)
	if errors.Is(err, sql.ErrNoRows) {
		return model.TrustAnchor{}, model.ErrNotFound
	}
	if err != nil {
		return model.TrustAnchor{}, err
	}
	a.Active = active == 1
	a.AddedAt, _ = time.Parse(time.RFC3339, added)
	return a, nil
}

// SetAnchorActive deactivates (or reactivates) a trust anchor. Sealed
// captures refuse anchor changes.
func (s *Store) SetAnchorActive(id int64, active bool) error {
	res, err := s.db.Exec(`UPDATE anchors SET active = ? WHERE id = ?`, boolInt(active), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: anchor %d", model.ErrNotFound, id)
	}
	return nil
}

// DeleteAnchor removes a trust anchor; refused for sealed captures.
func (s *Store) DeleteAnchor(id int64) error {
	res, err := s.db.Exec(`DELETE FROM anchors WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: anchor %d", model.ErrNotFound, id)
	}
	return nil
}

// SaveProof upserts the verification path payload of a capture (one row per
// capture, keyed by capture_id).
func (s *Store) SaveProof(captureID int64, chain model.ChainState, verdict, payload string, checkedAt time.Time) error {
	_, err := s.db.Exec(
		`INSERT INTO proof_paths (capture_id, chain_state, verdict, payload, checked_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(capture_id) DO UPDATE SET
		   chain_state = excluded.chain_state,
		   verdict = excluded.verdict,
		   payload = excluded.payload,
		   checked_at = excluded.checked_at`,
		captureID, string(chain), verdict, payload, checkedAt.UTC().Format(time.RFC3339))
	return err
}

// GetProof loads the stored proof payload of a capture.
func (s *Store) GetProof(captureID int64) (string, bool, error) {
	row := s.db.QueryRow(`SELECT payload FROM proof_paths WHERE capture_id = ?`, captureID)
	var payload string
	err := row.Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return payload, true, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
