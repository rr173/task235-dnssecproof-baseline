package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"task235-dnssecproof/internal/model"
)

// CreateCapture inserts a capture and returns it with its assigned id. The
// unique fingerprint makes duplicate uploads idempotent: a second upload of
// the same query+records returns the existing row.
func (s *Store) CreateCapture(c model.Capture) (model.Capture, error) {
	created, _, err := s.CreateCaptureOrGet(c)
	return created, err
}

// CreateCaptureOrGet atomically inserts a capture or returns the row that won
// a concurrent insert for the same fingerprint.
func (s *Store) CreateCaptureOrGet(c model.Capture) (model.Capture, bool, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO captures (label, source, query_name, query_type, state, clock_skew_seconds, fingerprint, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(fingerprint) DO NOTHING`,
		c.Label, c.Source, c.QueryName, c.QueryType, string(c.State), c.ClockSkew, c.Fingerprint, now, now,
	)
	if err != nil {
		return model.Capture{}, false, err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		existing, ok, err := s.CaptureByFingerprint(c.Fingerprint)
		if err != nil {
			return model.Capture{}, false, err
		}
		if !ok {
			return model.Capture{}, false, fmt.Errorf("capture fingerprint disappeared after conflict")
		}
		return existing, true, nil
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.Capture{}, false, err
	}
	c.ID = id
	c.CreatedAt = time.Now().UTC()
	c.UpdatedAt = c.CreatedAt
	return c, false, nil
}

// CaptureByFingerprint looks up a capture by its idempotency fingerprint.
func (s *Store) CaptureByFingerprint(fp string) (model.Capture, bool, error) {
	row := s.db.QueryRow(
		`SELECT id, label, source, query_name, query_type, state, clock_skew_seconds, fingerprint, created_at, updated_at
		 FROM captures WHERE fingerprint = ?`, fp)
	c, err := scanCapture(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Capture{}, false, nil
	}
	if err != nil {
		return model.Capture{}, false, err
	}
	return c, true, nil
}

// GetCapture loads one capture by id.
func (s *Store) GetCapture(id int64) (model.Capture, error) {
	row := s.db.QueryRow(
		`SELECT id, label, source, query_name, query_type, state, clock_skew_seconds, fingerprint, created_at, updated_at
		 FROM captures WHERE id = ?`, id)
	c, err := scanCapture(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Capture{}, model.ErrNotFound
	}
	return c, err
}

// ListCaptures returns all captures ordered by creation time descending.
func (s *Store) ListCaptures() ([]model.Capture, error) {
	rows, err := s.db.Query(
		`SELECT id, label, source, query_name, query_type, state, clock_skew_seconds, fingerprint, created_at, updated_at
		 FROM captures ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Capture
	for rows.Next() {
		c, err := scanCapture(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateCaptureState transitions a capture's batch state after validating the
// move against the model state machine.
func (s *Store) UpdateCaptureState(id int64, from, to model.BatchState) error {
	if from == model.BatchSealed {
		return nil
	}
	if !model.CanTransitionBatch(from, to) {
		return fmt.Errorf("%w: batch %d cannot move %s -> %s", model.ErrConflict, id, from, to)
	}
	res, err := s.db.Exec(
		`UPDATE captures SET state = ?, updated_at = ? WHERE id = ? AND state = ?`,
		string(to), time.Now().UTC().Format(time.RFC3339), id, string(from))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: batch %d is not in state %s", model.ErrConflict, id, from)
	}
	return nil
}

// RestoreVerification returns a batch to the state it had before a failed
// verification attempt, so operators can correct the evidence and retry.
func (s *Store) RestoreVerification(id int64, to model.BatchState) error {
	return s.UpdateCaptureState(id, model.BatchVerifying, to)
}

// SetClockSkew records the inferred responder clock skew on a capture.
func (s *Store) SetClockSkew(id int64, skew int64) error {
	_, err := s.db.Exec(
		`UPDATE captures SET clock_skew_seconds = ?, updated_at = ? WHERE id = ?`,
		skew, time.Now().UTC().Format(time.RFC3339), id)
	return err
}

// SaveRecords inserts records in one transaction, skipping duplicates
// (UNIQUE on capture_id, name, type, rdata).
func (s *Store) SaveRecords(records []model.DNSRecord) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		`INSERT OR IGNORE INTO records (capture_id, name, type, ttl, rdata, signer, inception, expiration, state)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range records {
		if _, err := stmt.Exec(r.CaptureID, r.Name, string(r.Type), r.TTL, r.RData, r.Signer, r.Inception, r.Expiration, string(r.State)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListRecords returns all records of a capture.
func (s *Store) ListRecords(captureID int64) ([]model.DNSRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, capture_id, name, type, ttl, rdata, signer, inception, expiration, state
		 FROM records WHERE capture_id = ? ORDER BY id`, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSRecord
	for rows.Next() {
		var r model.DNSRecord
		if err := rows.Scan(&r.ID, &r.CaptureID, &r.Name, &r.Type, &r.TTL, &r.RData, &r.Signer, &r.Inception, &r.Expiration, &r.State); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpdateRecordStates applies verification outcomes to stored records.
func (s *Store) UpdateRecordStates(states map[int64]model.RecordState) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for id, st := range states {
		if _, err := tx.Exec(`UPDATE records SET state = ? WHERE id = ?`, string(st), id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanCapture(row interface{ Scan(...any) error }) (model.Capture, error) {
	var c model.Capture
	var state string
	var created, updated string
	if err := row.Scan(&c.ID, &c.Label, &c.Source, &c.QueryName, &c.QueryType, &state, &c.ClockSkew, &c.Fingerprint, &created, &updated); err != nil {
		return model.Capture{}, err
	}
	c.State = model.BatchState(state)
	c.CreatedAt, _ = time.Parse(time.RFC3339, created)
	c.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return c, nil
}
