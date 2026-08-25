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

func TestExpiredSignatureKeepsProofBroken(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "signature.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	now := time.Now().Unix()
	valid := func(owner, covered string) string { return owner + " 60 IN RRSIG " + covered + " 8 2 60 " + num(now+3600) + " " + num(now-3600) + " 1 example.com. Zg==" }
	expired := "example.com. 60 IN RRSIG SOA 8 2 60 " + num(now-120) + " " + num(now-7200) + " 1 example.com. Zg=="
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "expired", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
		"example.com. 60 IN DNSKEY 257 3 8 key",
		"00000000000000000000000000000000 60 IN NSEC3 1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA",
		expired, valid("example.com.", "DNSKEY"), valid("00000000000000000000000000000000", "NSEC3"),
	}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	p, err := svc.VerifyCapture(c.ID)
	if err != nil { t.Fatalf("verify: %v", err) }
	if p.ChainState != model.ChainBroken || len(p.Conflicts) == 0 { t.Fatalf("expired signature was accepted: %+v", p) }
}

func num(v int64) string {
	if v == 0 { return "0" }
	var b [32]byte; i := len(b)
	for v > 0 { i--; b[i] = byte('0' + v%10); v /= 10 }
	return string(b[i:])
}
