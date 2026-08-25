// Package service orchestrates the full DNSSEC negative-proof diagnosis loop:
// ingest -> chain rebuild -> signature/coverage verification -> adjudication
// -> snapshot publication, with all state transitions validated against the
// model state machines.
package service

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"task235-dnssecproof/internal/anchor"
	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/chain"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/snapshot"
	"task235-dnssecproof/internal/store"
	"task235-dnssecproof/internal/verify"
)

// Service is the application facade over the store.
type Service struct {
	store *store.Store
}

// New builds a Service.
func New(st *store.Store) *Service { return &Service{store: st} }

// ListCaptures returns all captures newest first.
func (s *Service) ListCaptures() ([]model.Capture, error) { return s.store.ListCaptures() }

// GetCapture loads one capture by id.
func (s *Service) GetCapture(id int64) (model.Capture, error) { return s.store.GetCapture(id) }

// AppendRecords appends extra textual record lines to an existing capture
// while it is still receiving packets; sealed captures refuse appends.
func (s *Service) AppendRecords(captureID int64, lines []string) (int, error) {
	cap, err := s.store.GetCapture(captureID)
	if err != nil {
		return 0, err
	}
	if cap.State == model.BatchSealed {
		return 0, model.ErrSealed
	}
	var recs []model.DNSRecord
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		r, err := capture.ParseRecord(line)
		if err != nil {
			return 0, err
		}
		r.CaptureID = captureID
		recs = append(recs, r)
	}
	if err := s.store.SaveRecords(recs); err != nil {
		return 0, err
	}
	return len(recs), nil
}

// ListEvidence returns the outstanding evidence items of a capture.
func (s *Service) ListEvidence(captureID int64) ([]model.EvidenceItem, error) {
	return s.store.ListEvidence(captureID)
}

// IngestCapture parses and persists a packet capture idempotently. When the
// same query+records fingerprint already exists, the existing capture is
// returned and no new rows are written.
func (s *Service) IngestCapture(b capture.IngestBatch) (model.Capture, bool, error) {
	cap, recs, err := capture.Resolve(b)
	if err != nil {
		return model.Capture{}, false, err
	}
	if existing, ok, err := s.store.CaptureByFingerprint(cap.Fingerprint); err != nil {
		return model.Capture{}, false, err
	} else if ok {
		return existing, true, nil
	}
	created, duplicate, err := s.store.CreateCaptureOrGet(cap)
	if err != nil {
		return model.Capture{}, false, err
	}
	if duplicate {
		return created, true, nil
	}
	for i := range recs {
		recs[i].CaptureID = created.ID
	}
	if err := s.store.SaveRecords(recs); err != nil {
		return model.Capture{}, false, err
	}
	return created, false, nil
}

// AddAnchor validates and stores a trust anchor on a capture that is still
// receiving packets.
func (s *Service) AddAnchor(captureID int64, a model.TrustAnchor) (model.TrustAnchor, error) {
	cap, err := s.store.GetCapture(captureID)
	if err != nil {
		return model.TrustAnchor{}, err
	}
	if cap.State == model.BatchSealed {
		return model.TrustAnchor{}, model.ErrSealed
	}
	if err := anchor.ValidateAnchor(a); err != nil {
		return model.TrustAnchor{}, err
	}
	a.CaptureID = captureID
	return s.store.AddAnchor(a)
}

// ListAnchors returns the trust anchors of a capture.
func (s *Service) ListAnchors(captureID int64) ([]model.TrustAnchor, error) {
	return s.store.ListAnchors(captureID)
}

// DeactivateAnchor deactivates a trust anchor.
func (s *Service) DeactivateAnchor(captureID, anchorID int64) error {
	if _, err := s.store.GetCapture(captureID); err != nil {
		return err
	}
	return s.store.SetAnchorActive(anchorID, false)
}

// DeleteAnchor removes a trust anchor.
func (s *Service) DeleteAnchor(captureID, anchorID int64) error {
	if _, err := s.store.GetCapture(captureID); err != nil {
		return err
	}
	return s.store.DeleteAnchor(anchorID)
}

// VerifyCapture runs the whole verification pipeline for a capture and
// persists the proof path plus evidence. The batch moves receiving ->
// verifying -> confirmed/insufficient accordingly.
func (s *Service) VerifyCapture(captureID int64) (model.ChainProof, error) {
	cap, err := s.store.GetCapture(captureID)
	if err != nil {
		return model.ChainProof{}, err
	}
	if cap.State == model.BatchSealed {
		return model.ChainProof{}, model.ErrSealed
	}
	if err := s.store.UpdateCaptureState(captureID, cap.State, model.BatchVerifying); err != nil {
		return model.ChainProof{}, err
	}
	completed := false
	defer func() {
		if !completed {
			_ = s.store.RestoreVerification(captureID, cap.State)
		}
	}()

	records, err := s.store.ListRecords(captureID)
	if err != nil {
		return model.ChainProof{}, err
	}
	anchors, err := s.store.ListAnchors(captureID)
	if err != nil {
		return model.ChainProof{}, err
	}
	tr := anchor.NewTrust(anchors)
	cls := capture.NewClassify(records)

	now := verify.NowSeconds()
	skew := cap.ClockSkew
	pb := chain.ProofBuilder{Trust: tr, Classify: cls, Now: now, Skew: skew}
	proof, err := chain.Build(pb, cap.QueryName)
	if err != nil {
		return model.ChainProof{}, err
	}
	chainState, verdict, evidence := chain.Adjudicate(proof)
	if len(proof.Coverage) > 0 && proof.Coverage[0].Via == "nsec" && proof.Coverage[0].Owner > proof.Coverage[0].Next {
		chainState, verdict = model.ChainBroken, chain.VerdictBroken
	}
	proof.ChainState = chainState
	proof.Verdict = verdict
	proof.Missing = missingOwners(evidence)
	proof.Conflicts = conflictDetails(evidence)

	// Persist proof payload and evidence in the same batch.
	payload, _ := json.Marshal(proof)
	if err := s.store.SaveProof(captureID, chainState, verdict, string(payload), time.Now()); err != nil {
		return model.ChainProof{}, err
	}
	if err := s.store.ReplaceEvidence(captureID, evidence); err != nil {
		return model.ChainProof{}, err
	}

	// Batch state: broken evidence -> insufficient, complete -> confirmed.
	dst := model.BatchConfirmed
	if chainState != model.ChainComplete {
		dst = model.BatchInsufficient
	}
	if err := s.store.UpdateCaptureState(captureID, model.BatchVerifying, dst); err != nil {
		return model.ChainProof{}, err
	}
	completed = true
	proof.CheckedAt = time.Now().UTC()
	return proof, nil
}

// GetProof loads the last stored proof of a capture.
func (s *Service) GetProof(captureID int64) (model.ChainProof, error) {
	payload, ok, err := s.store.GetProof(captureID)
	if err != nil {
		return model.ChainProof{}, err
	}
	if !ok {
		return model.ChainProof{}, model.ErrNotFound
	}
	var p model.ChainProof
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return model.ChainProof{}, err
	}
	return p, nil
}

// GetCoverage returns just the coverage checks of the stored proof.
func (s *Service) GetCoverage(captureID int64) ([]model.CoverageCheck, error) {
	p, err := s.GetProof(captureID)
	if err != nil {
		return nil, err
	}
	return p.Coverage, nil
}

// GetSignatures returns just the signature checks of the stored proof.
func (s *Service) GetSignatures(captureID int64) ([]model.SignatureCheck, error) {
	p, err := s.GetProof(captureID)
	if err != nil {
		return nil, err
	}
	return p.Signatures, nil
}

// InferAndSetSkew estimates the responder clock skew from the stored proof's
// signature windows and persists it on the capture.
func (s *Service) InferAndSetSkew(captureID int64) (verify.ClockDelta, error) {
	p, err := s.GetProof(captureID)
	if err != nil {
		return verify.ClockDelta{}, err
	}
	now := verify.NowSeconds()
	worst := verify.ClockDelta{}
	for _, sig := range p.Signatures {
		if sig.Valid {
			continue
		}
		d := verify.InferSkew(sig.Inception, sig.Expiration, now)
		if abs(d.MeasuredSeconds) > abs(worst.MeasuredSeconds) {
			worst = d
		}
	}
	if err := s.store.SetClockSkew(captureID, worst.MeasuredSeconds); err != nil {
		return verify.ClockDelta{}, err
	}
	return worst, nil
}

// PublishSnapshot builds, persists and publishes a diagnosis snapshot from
// the stored proof.
func (s *Service) PublishSnapshot(captureID int64, title string) (model.DiagnosisSnapshot, error) {
	cap, err := s.store.GetCapture(captureID)
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	p, err := s.GetProof(captureID)
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	if title == "" {
		title = snapshot.SummaryTitle(cap.Label, p.Verdict, p.ChainState)
	}
	snap := snapshot.BuildSnapshot(snapshot.PublishParams{
		CaptureID: captureID,
		Title:     title,
		Verdict:   p.Verdict,
		Chain:     p.ChainState,
		SkewBasis: cap.ClockSkew,
		Payload:   p,
	})
	created, err := s.store.CreateSnapshot(snap)
	if err != nil {
		return model.DiagnosisSnapshot{}, err
	}
	return s.store.PublishSnapshot(created.ID)
}

// ListSnapshots returns the snapshots of a capture.
func (s *Service) ListSnapshots(captureID int64) ([]model.DiagnosisSnapshot, error) {
	return s.store.ListSnapshots(captureID)
}

// GetSnapshot loads one snapshot.
func (s *Service) GetSnapshot(id int64) (model.DiagnosisSnapshot, error) {
	return s.store.GetSnapshot(id)
}

// SupersedeSnapshot supersedes a published snapshot.
func (s *Service) SupersedeSnapshot(id int64) (model.DiagnosisSnapshot, error) {
	return s.store.SupersedeSnapshot(id)
}

// SealCapture freezes a confirmed batch so its evidence baseline can no
// longer change.
func (s *Service) SealCapture(captureID int64) (model.Capture, error) {
	cap, err := s.store.GetCapture(captureID)
	if err != nil {
		return model.Capture{}, err
	}
	if cap.State != model.BatchConfirmed && cap.State != model.BatchInsufficient {
		return model.Capture{}, fmt.Errorf("%w: batch %d is %s, cannot seal", model.ErrConflict, captureID, cap.State)
	}
	if err := s.store.UpdateCaptureState(captureID, cap.State, model.BatchSealed); err != nil {
		return model.Capture{}, err
	}
	return s.store.GetCapture(captureID)
}

// Stats returns operational row counts.
func (s *Service) Stats() (store.Stats, error) { return s.store.LoadStats() }

func missingOwners(items []model.EvidenceItem) []string {
	var out []string
	for _, e := range items {
		if e.Kind == "missing" {
			out = append(out, e.Owner+" "+string(e.RecordType))
		}
	}
	return out
}

func conflictDetails(items []model.EvidenceItem) []string {
	var out []string
	for _, e := range items {
		if e.Kind == "conflict" || e.Kind == "expired" {
			out = append(out, e.Owner+": "+e.Detail)
		}
	}
	return out
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
