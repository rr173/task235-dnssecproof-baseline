package probe

import (
	"path/filepath"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestSuccessfulReverificationClearsOldEvidence(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "evidence.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "evidence", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5", "example.com. 60 IN DNSKEY 257 3 8 key",
	}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	p, err := svc.VerifyCapture(c.ID)
	if err != nil || p.ChainState != model.ChainBroken { t.Fatalf("first verify: %+v %v", p, err) }
	items, err := svc.ListEvidence(c.ID)
	if err != nil || len(items) == 0 { t.Fatalf("missing initial evidence: %v %v", items, err) }
	if _, err := svc.AppendRecords(c.ID, []string{"00000000000000000000000000000000 60 IN NSEC3 1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA"}); err != nil { t.Fatalf("append fix: %v", err) }
	p, err = svc.VerifyCapture(c.ID)
	if err != nil || p.ChainState != model.ChainComplete { t.Fatalf("second verify: %+v %v", p, err) }
	items, err = svc.ListEvidence(c.ID)
	if err != nil || len(items) != 0 { t.Fatalf("stale evidence remains: %v %v", items, err) }
}
