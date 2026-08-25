package probe

import (
	"path/filepath"
	"testing"
	"time"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func TestDelegationGapKeepsNegativeProofBroken(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "delegation.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	svc := service.New(st)
	now := time.Now().Unix()
	sig := func(owner, covered string) string {
		return owner + " 60 IN RRSIG " + covered + " 8 2 60 " + itoa(now+3600) + " " + itoa(now-3600) + " 1 example.com. Zg=="
	}
	c, _, err := svc.IngestCapture(capture.IngestBatch{
		Label: "delegation-gap", Source: "probe", QueryLine: "nx.child.example.com. IN A",
		Records: []string{
			"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
			"example.com. 60 IN DNSKEY 257 3 8 key",
			"child.example.com. 60 IN SOA ns.child.example.com. hostmaster.example.com. 1 2 3 4 5",
			"child.example.com. 60 IN DNSKEY 257 3 8 key",
			"child.example.com. 60 IN NSEC3 1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA",
			sig("example.com.", "SOA"), sig("example.com.", "DNSKEY"),
			sig("child.example.com.", "SOA"), sig("child.example.com.", "DNSKEY"),
			sig("child.example.com.", "NSEC3"),
		},
	})
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	p, err := svc.VerifyCapture(c.ID)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if p.ChainState != model.ChainBroken || len(p.Missing) == 0 {
		t.Fatalf("missing child delegation was accepted: state=%s missing=%v", p.ChainState, p.Missing)
	}
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [32]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
