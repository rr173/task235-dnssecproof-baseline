package probe

import (
	"fmt"
	"path/filepath"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/coverage"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestNSEC3NonDefaultParametersStillCoverQuery(t *testing.T) {
	h, err := coverage.HashName("nx.example.com", 1, 2, "abcd")
	if err != nil { t.Fatalf("hash: %v", err) }
	st, err := store.Open(filepath.Join(t.TempDir(), "nsec3.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	sig := func(owner, covered string) string { return fmt.Sprintf("%s 60 IN RRSIG %s 8 2 60 4102444800 1 1 example.com. Zg==", owner, covered) }
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "nsec3-params", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
		"example.com. 60 IN DNSKEY 257 3 8 key",
		"00000000000000000000000000000000 60 IN NSEC3 1 0 2 abcd " + h + " NS SOA",
		sig("example.com.", "SOA"), sig("example.com.", "DNSKEY"), sig("00000000000000000000000000000000", "NSEC3"),
	}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	p, err := svc.VerifyCapture(c.ID)
	if err != nil || p.ChainState != model.ChainComplete { t.Fatalf("parameterized NSEC3 was not accepted: state=%s err=%v", p.ChainState, err) }
}
