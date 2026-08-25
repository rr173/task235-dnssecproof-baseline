package store

import (
	"task235-dnssecproof/internal/model"
)

// ReplaceEvidence deletes prior evidence rows of a capture and inserts the
// freshly adjudicated ones in one transaction, so the evidence view always
// reflects the latest verification run.
func (s *Store) ReplaceEvidence(captureID int64, items []model.EvidenceItem) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(items) > 0 {
		if _, err := tx.Exec(`DELETE FROM evidence WHERE capture_id = ?`, captureID); err != nil {
			return err
		}
	}
	stmt, err := tx.Prepare(
		`INSERT INTO evidence (capture_id, kind, owner, record_type, detail, resolved)
		 VALUES (?, ?, ?, ?, ?, 0)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range items {
		if _, err := stmt.Exec(captureID, e.Kind, e.Owner, string(e.RecordType), e.Detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListEvidence returns the outstanding (unresolved) evidence of a capture.
func (s *Store) ListEvidence(captureID int64) ([]model.EvidenceItem, error) {
	rows, err := s.db.Query(
		`SELECT id, capture_id, kind, owner, record_type, detail, resolved
		 FROM evidence WHERE capture_id = ? AND resolved = 0 ORDER BY id`, captureID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.EvidenceItem
	for rows.Next() {
		var e model.EvidenceItem
		var rowID int64
		var rt string
		var resolved int
		if err := rows.Scan(&rowID, &e.CaptureID, &e.Kind, &e.Owner, &rt, &e.Detail, &resolved); err != nil {
			return nil, err
		}
		e.RecordType = model.RRType(rt)
		e.Resolved = resolved == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// ResolveEvidence marks a piece of evidence as resolved once the operator has
// corrected the underlying records.
func (s *Store) ResolveEvidence(id int64) error {
	_, err := s.db.Exec(`UPDATE evidence SET resolved = 1 WHERE id = ?`, id)
	return err
}

// Stats is a lightweight operational summary used by the self-check API.
type Stats struct {
	Captures   int `json:"captures"`
	Records    int `json:"records"`
	Anchors    int `json:"anchors"`
	Snapshots  int `json:"snapshots"`
	OpenProofs int `json:"open_proofs"`
}

// LoadStats aggregates row counts across tables.
func (s *Store) LoadStats() (Stats, error) {
	var st Stats
	queries := []struct {
		q   string
		dst *int
	}{
		{`SELECT COUNT(*) FROM captures`, &st.Captures},
		{`SELECT COUNT(*) FROM records`, &st.Records},
		{`SELECT COUNT(*) FROM anchors`, &st.Anchors},
		{`SELECT COUNT(*) FROM snapshots`, &st.Snapshots},
		{`SELECT COUNT(*) FROM proof_paths WHERE chain_state IN ('candidate','broken')`, &st.OpenProofs},
	}
	for _, q := range queries {
		if err := s.db.QueryRow(q.q).Scan(q.dst); err != nil {
			return Stats{}, err
		}
	}
	return st, nil
}
