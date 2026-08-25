package probe

import (
	"errors"
	"path/filepath"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestSealedCaptureRejectsAllMutationPaths(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "sealed.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "sealed", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5"}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	if _, err := svc.VerifyCapture(c.ID); err != nil { t.Fatalf("verify: %v", err) }
	if _, err := svc.SealCapture(c.ID); err != nil { t.Fatalf("seal: %v", err) }
	if _, err := svc.AppendRecords(c.ID, []string{"example.com. 60 IN DNSKEY 257 3 8 key"}); !errors.Is(err, model.ErrSealed) { t.Fatalf("append after seal err=%v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 2, Algorithm: 8, PublicKey: "key2"}); !errors.Is(err, model.ErrSealed) { t.Fatalf("anchor after seal err=%v", err) }
}
