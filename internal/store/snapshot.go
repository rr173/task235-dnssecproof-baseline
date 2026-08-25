package store

import (
	"database/sql"
	"errors"
	"time"

	"task235-dnssecproof/internal/model"
)

// CreateSnapshot inserts a diagnosis snapshot in draft state.
func (s *Store) CreateSnapshot(snap model.DiagnosisSnapshot) (model.DiagnosisSnapshot, error) {
	snap.PublishedAt = time.Now().UTC()
	res, err := s.db.Exec(
		`INSERT INTO snapshots (capture_id, state, title, verdict, chain_state, skew_basis, evidence_digest, published_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.CaptureID, string(snap.State), snap.Title, snap.Verdict, string(snap.ChainState), snap.SkewBasis,
		snap.EvidenceDigest, snap.PublishedAt.UTC().Format(time.RFC3339))
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	id, _ := res.LastInsertId()
	snap.ID = id
	return snap, nil
}

// PublishSnapshot transitions a draft snapshot to published.
func (s *Store) PublishSnapshot(id int64) (model.DiagnosisSnapshot, error) {
	snap, err := s.GetSnapshot(id)
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	if !model.CanTransitionSnapshot(snap.State, model.SnapshotPublished) {
		return model.DiagnosisSnapshot{}, model.ErrConflict
	}
	tx, err := s.db.Begin()
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`UPDATE snapshots SET state = ?, superseded_at = ?
		 WHERE capture_id = ? AND state = ? AND id <> ?`,
		string(model.SnapshotSuperseded), time.Now().UTC().Format(time.RFC3339),
		snap.CaptureID, string(model.SnapshotPublished), id); err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	result, err := tx.Exec(
		`UPDATE snapshots SET state = ? WHERE id = ? AND state = ?`,
		string(model.SnapshotPublished), id, string(model.SnapshotDraft))
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return model.DiagnosisSnapshot{}, model.ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	snap.State = model.SnapshotPublished
	return snap, nil
}

// SupersedeSnapshot marks a published snapshot superseded; the previous
// snapshot of the same capture is superseded first, so only one snapshot is
// live per capture at any time.
func (s *Store) SupersedeSnapshot(id int64) (model.DiagnosisSnapshot, error) {
	snap, err := s.GetSnapshot(id)
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	if !model.CanTransitionSnapshot(snap.State, model.SnapshotSuperseded) {
		return model.DiagnosisSnapshot{}, model.ErrConflict
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = s.db.Exec(
		`UPDATE snapshots SET state = ?, superseded_at = ? WHERE id = ? AND state = ?`,
		string(model.SnapshotSuperseded), now, id, string(model.SnapshotPublished))
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	snap.State = model.SnapshotSuperseded
	return snap, nil
}

// GetSnapshot loads one snapshot by id.
func (s *Store) GetSnapshot(id int64) (model.DiagnosisSnapshot, error) {
	row := s.db.QueryRow(
		`SELECT id, capture_id, state, title, verdict, chain_state, skew_basis, evidence_digest, published_at, superseded_at
		 FROM snapshots WHERE id = ?`, id)
	snap, err := scanSnapshot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.DiagnosisSnapshot{}, model.ErrNotFound
	}
	return snap, err
}

// ListSnapshots returns all snapshots of a capture, newest first.
func (s *Store) ListSnapshots(captureID int64) ([]model.DiagnosisSnapshot, error) {
	rows, err := s.db.Query(
		`SELECT id, capture_id, state, title, verdict, chain_state, skew_basis, evidence_digest, published_at, superseded_at
		 FROM snapshots WHERE capture_id = ? ORDER BY id DESC`, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DiagnosisSnapshot
	for rows.Next() {
		snap, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err()
}

func scanSnapshot(row interface{ Scan(...any) error }) (model.DiagnosisSnapshot, error) {
	var s model.DiagnosisSnapshot
	var state, chainState, pub, sup sql.NullString
	if err := row.Scan(&s.ID, &s.CaptureID, &state, &s.Title, &s.Verdict, &chainState, &s.SkewBasis, &s.EvidenceDigest, &pub, &sup); err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	s.State = model.SnapshotState(state.String)
	s.ChainState = model.ChainState(chainState.String)
	s.PublishedAt, _ = time.Parse(time.RFC3339, pub.String)
	if sup.Valid && sup.String != "" {
		t, _ := time.Parse(time.RFC3339, sup.String)
		s.SupersededAt = &t
	}
	return s, nil
}
