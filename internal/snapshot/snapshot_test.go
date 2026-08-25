package snapshot

import (
	"testing"

	"task235-dnssecproof/internal/model"
)

func TestSnapshotDigestDetectsPayloadChanges(t *testing.T) {
	payload := model.ChainProof{CaptureID: 7, ChainState: model.ChainComplete, Verdict: "complete"}
	snap := BuildSnapshot(PublishParams{CaptureID: 7, Title: "proof", Verdict: "complete", Chain: model.ChainComplete, Payload: payload})
	if snap.State != model.SnapshotDraft || snap.EvidenceDigest == "" {
		t.Fatalf("invalid snapshot: %+v", snap)
	}
	if err := VerifyDigest(snap, payload); err != nil {
		t.Fatalf("matching payload rejected: %v", err)
	}
	payload.Verdict = "changed"
	if err := VerifyDigest(snap, payload); err == nil {
		t.Fatal("changed payload must invalidate digest")
	}
}

func TestComposeDiagnosisSeparatesMissingExpiredAndCoverage(t *testing.T) {
	d := ComposeDiagnosis(model.ChainProof{
		CaptureID: 3, ChainState: model.ChainBroken, Verdict: "broken",
		Missing: []string{"nx.example.com NSEC"}, Conflicts: []string{"example.com: mismatch"},
		Signatures: []model.SignatureCheck{{Signer: "example.com", Valid: false, Reason: "expired: now 2 > expiration 1"}},
		Coverage:   []model.CoverageCheck{{Covered: true, Via: "nsec3"}},
	})
	if len(d.Missing) != 1 || len(d.Conflicts) != 1 || len(d.Expired) != 1 || d.CoverageVia != "nsec3" {
		t.Fatalf("unexpected diagnosis: %+v", d)
	}
}
