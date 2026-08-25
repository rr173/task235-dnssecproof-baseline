package probe

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
	"task235-dnssecproof/internal/verify"
)

func TestInferredClockSkewMakesSignatureAndSnapshotConsistent(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "clock.db"))
	if err != nil { t.Fatalf("open: %v", err) }
	defer st.Close()
	svc := service.New(st)
	now := time.Now().Unix()
	old := func(owner, covered string) string { return owner + " 60 IN RRSIG " + covered + " 8 2 60 " + integer(now-60) + " " + integer(now-7200) + " 1 example.com. Zg==" }
	c, _, err := svc.IngestCapture(capture.IngestBatch{Label: "clock", Source: "probe", QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5", "example.com. 60 IN DNSKEY 257 3 8 key",
		"00000000000000000000000000000000 60 IN NSEC3 1 0 0 - VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV NS SOA",
		old("example.com.", "SOA"), old("example.com.", "DNSKEY"), old("00000000000000000000000000000000", "NSEC3"),
	}})
	if err != nil { t.Fatalf("ingest: %v", err) }
	if _, err := svc.AddAnchor(c.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil { t.Fatalf("anchor: %v", err) }
	if _, err := svc.VerifyCapture(c.ID); err != nil { t.Fatalf("verify: %v", err) }
	verify.NowSeconds = func() int64 { return now }
	defer func() { verify.NowSeconds = func() int64 { return time.Now().Unix() } }()
	d, err := svc.InferAndSetSkew(c.ID)
	if err != nil || d.MeasuredSeconds <= 0 { t.Fatalf("skew inference=%+v err=%v", d, err) }
	p, err := svc.VerifyCapture(c.ID)
	if err != nil || p.ChainState != model.ChainComplete { t.Fatalf("skew did not rescue proof: %+v %v", p, err) }
	snap, err := svc.PublishSnapshot(c.ID, "clock")
	if err != nil || snap.SkewBasis != d.MeasuredSeconds { t.Fatalf("snapshot basis=%d delta=%d err=%v", snap.SkewBasis, d.MeasuredSeconds, err) }
}

func integer(v int64) string { return fmt.Sprintf("%d", v) }
