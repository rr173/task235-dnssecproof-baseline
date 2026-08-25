package probe

import (
	"path/filepath"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestWrappedNSECIntervalCompletesNegativeProof(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "nsec-wrap.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "nsec-wrap", Source: "probe", QueryLine: "zz.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5", "example.com. 60 IN DNSKEY 257 3 8 key",
		"z.example.com. 60 IN NSEC a.example.com. NS SOA",
	}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	p, err := svc.VerifyCapture(c.ID)
	if err != nil || p.ChainState != model.ChainComplete || p.Coverage[0].Via != "nsec" { t.Fatalf("wrapped NSEC not accepted: %+v %v", p, err) }
}
