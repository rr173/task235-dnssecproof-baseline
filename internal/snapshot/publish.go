// Package snapshot turns adjudicated proof evidence into immutable published
// diagnosis snapshots that retain the time basis (skew) at publication.
package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"task235-dnssecproof/internal/model"
)

// PublishParams is the input for creating a diagnosis snapshot from a proof.
type PublishParams struct {
	CaptureID int64
	Title     string
	Verdict   string
	Chain     model.ChainState
	SkewBasis int64
	Payload   model.ChainProof
}

// BuildSnapshot derives the snapshot record and its evidence digest. The
// digest commits the full proof payload, making the snapshot immutable: any
// later change to the underlying records would invalidate the digest.
func BuildSnapshot(p PublishParams) model.DiagnosisSnapshot {
	p.Payload.CheckedAt = time.Now().UTC()
	raw, _ := json.Marshal(p.Payload)
	sum := sha256.Sum256(raw)
	return model.DiagnosisSnapshot{
		CaptureID:      p.CaptureID,
		State:          model.SnapshotDraft,
		Title:          p.Title,
		Verdict:        p.Verdict,
		ChainState:     p.Chain,
		SkewBasis:      p.SkewBasis,
		PublishedAt:    time.Now().UTC(),
		EvidenceDigest: hex.EncodeToString(sum[:]),
	}
}

// VerifyDigest re-checks that a snapshot's digest still matches the payload.
func VerifyDigest(s model.DiagnosisSnapshot, payload model.ChainProof) error {
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if got != s.EvidenceDigest {
		return fmt.Errorf("snapshot %d evidence digest mismatch: got %s want %s", s.ID, got, s.EvidenceDigest)
	}
	return nil
}

// SummaryTitle produces a human-readable snapshot title from a verdict.
func SummaryTitle(capLabel, verdict string, chain model.ChainState) string {
	return fmt.Sprintf("%s: %s (%s)", capLabel, verdict, chain)
}
