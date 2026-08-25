package probe

import (
	"path/filepath"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestNSEC3FallbackRemainsAvailableWhenNSECMisses(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "fallback.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "fallback", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
		"example.com. 60 IN DNSKEY 257 3 8 key",
		"a.example.com. 60 IN NSEC b.example.com. NS",
		"00000000000000000000000000000000 60 IN NSEC3 1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA",
	}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	p, err := svc.VerifyCapture(c.ID)
	if err != nil || p.ChainState != model.ChainComplete || len(p.Coverage) != 1 || p.Coverage[0].Via != "nsec3" { t.Fatalf("NSEC3 fallback lost: proof=%+v err=%v", p, err) }
}
