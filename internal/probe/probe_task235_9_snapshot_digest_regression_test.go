package probe

import (
	"path/filepath"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/snapshot"
	"task235-dnssecproof/internal/store"
)

func TestPublishedSnapshotRetainsOriginalEvidenceDigest(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "snapshot-digest.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "snapshot-digest", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5"}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	if _, err := svc.VerifyCapture(c.ID); err != nil { t.Fatalf("verify: %v", err) }
	oldProof, err := svc.GetProof(c.ID)
	if err != nil { t.Fatalf("old proof: %v", err) }
	snap, err := svc.PublishSnapshot(c.ID, "immutable")
	if err != nil { t.Fatalf("publish: %v", err) }
	if err := snapshot.VerifyDigest(snap, oldProof); err != nil { t.Fatalf("initial digest: %v", err) }
	if _, err := svc.AppendRecords(c.ID, []string{"00000000000000000000000000000000 60 IN NSEC3 1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA"}); err != nil { t.Fatalf("append: %v", err) }
	if _, err := svc.VerifyCapture(c.ID); err != nil { t.Fatalf("reverify: %v", err) }
	if err := snapshot.VerifyDigest(snap, oldProof); err != nil { t.Fatalf("published digest changed after reverify: %v", err) }
}
