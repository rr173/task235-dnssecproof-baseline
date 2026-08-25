package store

import (
	"path/filepath"
	"testing"
	"time"

	"task235-dnssecproof/internal/model"
)

func TestStorePersistsCoreRowsAndEnforcesTransitions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	c, err := st.CreateCapture(model.Capture{
		Label: "capture", Source: "test", QueryName: "nx.example.com", QueryType: "A",
		State: model.BatchReceiving, Fingerprint: "fp-store",
	})
	if err != nil {
		t.Fatalf("create capture: %v", err)
	}
	records := []model.DNSRecord{{CaptureID: c.ID, Name: "example.com", Type: model.TypeSOA, TTL: 60, RData: "ns.example.com."}}
	if err := st.SaveRecords(append(records, records[0])); err != nil {
		t.Fatalf("save records: %v", err)
	}
	if got, err := st.ListRecords(c.ID); err != nil || len(got) != 1 {
		t.Fatalf("deduplicated records = %d, err=%v", len(got), err)
	}
	anchor, err := st.AddAnchor(model.TrustAnchor{CaptureID: c.ID, Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"})
	if err != nil || anchor.ID == 0 {
		t.Fatalf("add anchor: %+v %v", anchor, err)
	}
	if err := st.UpdateCaptureState(c.ID, model.BatchReceiving, model.BatchVerifying); err != nil {
		t.Fatalf("transition: %v", err)
	}
	if err := st.UpdateCaptureState(c.ID, model.BatchReceiving, model.BatchConfirmed); err == nil {
		t.Fatal("illegal transition should fail")
	}
	if err := st.ReplaceEvidence(c.ID, []model.EvidenceItem{{CaptureID: c.ID, Kind: "missing", Owner: "nx.example.com", RecordType: model.TypeNSEC, Detail: "gap"}}); err != nil {
		t.Fatalf("replace evidence: %v", err)
	}
	evidence, err := st.ListEvidence(c.ID)
	if err != nil || len(evidence) != 1 || evidence[0].Owner != "nx.example.com" {
		t.Fatalf("evidence = %+v, err=%v", evidence, err)
	}
	if err := st.SaveProof(c.ID, model.ChainBroken, "broken", "{}", time.Unix(10, 0)); err != nil {
		t.Fatalf("save proof: %v", err)
	}
	stats, err := st.LoadStats()
	if err != nil || stats.Captures != 1 || stats.Records != 1 || stats.Anchors != 1 || stats.OpenProofs != 1 {
		t.Fatalf("stats = %+v, err=%v", stats, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	if _, ok, err := st2.CaptureByFingerprint("fp-store"); err != nil || !ok {
		t.Fatalf("capture did not survive restart: ok=%v err=%v", ok, err)
	}
}
