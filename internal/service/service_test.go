package service

import (
	"path/filepath"
	"testing"
	"time"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/coverage"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/store"
	"task235-dnssecproof/internal/verify"
)

// TestIngestIdempotent proves that re-uploading the same capture returns the
// existing row instead of inserting a duplicate.
func TestIngestIdempotent(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	b := capture.IngestBatch{
		Label: "dup", Source: "s", QueryLine: "nx.example.com. IN A",
		Records: []string{"example.com. 3600 IN SOA ns1.example.com. h.example.com. 1 2 3 4 5"},
	}
	c1, dup1, err := svc.IngestCapture(b)
	if err != nil {
		t.Fatalf("ingest 1: %v", err)
	}
	c2, dup2, err := svc.IngestCapture(b)
	if err != nil {
		t.Fatalf("ingest 2: %v", err)
	}
	if c1.ID != c2.ID || !dup2 || dup1 {
		t.Fatalf("idempotency violated: id1=%d id2=%d dup1=%v dup2=%v", c1.ID, c2.ID, dup1, dup2)
	}
}

// TestNSECIntervalCovers verifies interval semantics: a name inside (owner,
// next] is covered; a name outside is not; the same-owner record is skipped.
func TestNSECIntervalCovers(t *testing.T) {
	rec := model.DNSRecord{Name: "a.example.com.", Type: model.TypeNSEC, RData: "c.example.com. A NS"}
	ivs := coverage.NewNSECIntervals([]model.DNSRecord{rec})
	if _, ok := coverage.CoverNSEC(ivs, "b.example.com."); !ok {
		t.Fatal("b.example.com should be covered by (a.example.com, c.example.com]")
	}
	if _, ok := coverage.CoverNSEC(ivs, "d.example.com."); ok {
		t.Fatal("d.example.com should not be covered")
	}
	if _, ok := coverage.CoverNSEC(ivs, "a.example.com."); ok {
		t.Fatal("same-owner name must be skipped (it exists, not NXDOMAIN)")
	}
}

// TestNSEC3HashCoverage verifies NSEC3 hash computation and the full-space
// interval logic.
func TestNSEC3HashCoverage(t *testing.T) {
	rec := model.DNSRecord{
		Name:  "00000000000000000000000000000000",
		Type:  model.TypeNSEC3,
		RData: "1 0 0 - vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv NS SOA",
	}
	ivs := coverage.NewNSEC3Intervals([]model.DNSRecord{rec})
	if len(ivs) != 1 {
		t.Fatalf("expected 1 interval, got %d", len(ivs))
	}
	if _, ok := coverage.CoverNSEC3(ivs, "nx.example.com."); !ok {
		t.Fatal("nx.example.com should be covered by the full-space interval")
	}
}

// TestSignatureWindow verifies the inception/expiration window logic and skew
// tolerance.
func TestSignatureWindow(t *testing.T) {
	now := int64(1_787_000_000)
	sig := model.DNSRecord{Name: "example.com", Type: model.TypeRRSIG, Signer: "example.com", Inception: now - 3600, Expiration: now + 3600}
	if c := verify.CheckWindow(sig, now, 0); !c.Valid {
		t.Fatalf("valid signature rejected: %s", c.Reason)
	}
	expired := model.DNSRecord{Name: "example.com", Type: model.TypeRRSIG, Signer: "example.com", Inception: now - 7200, Expiration: now - 3600}
	if c := verify.CheckWindow(expired, now, 0); c.Valid {
		t.Fatal("expired signature accepted")
	}
	// Skew tolerance rescues the expired signature.
	if c := verify.CheckWindow(expired, now, 7200); !c.Valid {
		t.Fatalf("skewed signature not rescued: %s", c.Reason)
	}
}

// TestBatchStateMachine validates transition rules and rejection of illegal
// moves.
func TestBatchStateMachine(t *testing.T) {
	if !model.CanTransitionBatch(model.BatchReceiving, model.BatchVerifying) {
		t.Fatal("receiving -> verifying should be legal")
	}
	if model.CanTransitionBatch(model.BatchSealed, model.BatchVerifying) {
		t.Fatal("sealed -> verifying must be illegal")
	}
	if !model.CanTransitionChain(model.ChainBroken, model.ChainComplete) {
		t.Fatal("broken -> complete should be legal (after record fix)")
	}
	if !model.CanTransitionSnapshot(model.SnapshotPublished, model.SnapshotSuperseded) {
		t.Fatal("published -> superseded should be legal")
	}
}

// TestVerifyBrokenThenComplete drives the full loop: a capture without a
// covering NSEC3 verifies broken; adding the covering record makes the same
// query verify complete and publish a snapshot that survives restart.
func TestVerifyBrokenThenComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "loop.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	svc := New(st)

	inc := time.Now().Add(-48 * time.Hour).Unix()
	exp := time.Now().Add(48 * time.Hour).Unix()
	soa := "example.com. 3600 IN SOA ns1.example.com. h.example.com. 1 2 3 4 5"
	dnskey := "example.com. 3600 IN DNSKEY 257 3 8 AwEAAaGutE2XWkXp1GzqQ8GvJ9u1Lk=="
	sig := func(tp string) string {
		return "example.com. 3600 IN RRSIG " + tp + " 8 2 3600 " + itoa(exp) + " " + itoa(inc) + " 12345 example.com. dGVzdA=="
	}

	broken := capture.IngestBatch{
		Label: "b", Source: "s", QueryLine: "nx.example.com. IN A",
		Records: []string{soa, dnskey, sig("SOA"), sig("DNSKEY")},
	}
	cap1, _, err := svc.IngestCapture(broken)
	if err != nil {
		t.Fatalf("ingest broken: %v", err)
	}
	if _, err := svc.AddAnchor(cap1.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 12345, Algorithm: 8, PublicKey: "x"}); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	p1, err := svc.VerifyCapture(cap1.ID)
	if err != nil {
		t.Fatalf("verify broken: %v", err)
	}
	if p1.ChainState != "broken" {
		t.Fatalf("expected broken, got %s", p1.ChainState)
	}
	if len(p1.Missing) == 0 {
		t.Fatal("expected missing-coverage evidence")
	}

	complete := capture.IngestBatch{
		Label: "c", Source: "s", QueryLine: "nx.example.com. IN A",
		Records: []string{
			soa, dnskey,
			"00000000000000000000000000000000 3600 IN NSEC3 1 0 0 - vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv NS SOA",
			sig("SOA"), sig("DNSKEY"),
		},
	}
	cap2, _, err := svc.IngestCapture(complete)
	if err != nil {
		t.Fatalf("ingest complete: %v", err)
	}
	if _, err := svc.AddAnchor(cap2.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 12345, Algorithm: 8, PublicKey: "x"}); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	p2, err := svc.VerifyCapture(cap2.ID)
	if err != nil {
		t.Fatalf("verify complete: %v", err)
	}
	if p2.ChainState != "complete" {
		t.Fatalf("expected complete, got %s (%s)", p2.ChainState, p2.Verdict)
	}

	snap, err := svc.PublishSnapshot(cap2.ID, "")
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if snap.State != "published" {
		t.Fatalf("snapshot state %s", snap.State)
	}

	// Persistence across restart: close and reopen the same DB file, then
	// re-verify and confirm the snapshot survived.
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	st2, err := store.Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st2.Close()
	svc2 := New(st2)
	if _, err := svc2.VerifyCapture(cap2.ID); err != nil {
		t.Fatalf("re-verify after reopen: %v", err)
	}
	snaps, err := st2.ListSnapshots(cap2.ID)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	if len(snaps) == 0 || snaps[0].State != "published" {
		t.Fatalf("snapshot did not survive restart: %+v", snaps)
	}
}

func TestVerifyFailureRestoresBatchForRetry(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	b := capture.IngestBatch{
		Label: "retry", Source: "test", QueryLine: "nx.example.com. IN A",
		Records: []string{"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5"},
	}
	cap1, _, err := svc.IngestCapture(b)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := svc.VerifyCapture(cap1.ID); err == nil {
		t.Fatal("verification without an anchor should fail")
	}
	state, err := svc.GetCapture(cap1.ID)
	if err != nil || state.State != model.BatchReceiving {
		t.Fatalf("failed verification left state=%s err=%v", state.State, err)
	}
	if _, err := svc.AddAnchor(cap1.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil {
		t.Fatalf("add anchor after failure: %v", err)
	}
	if _, err := svc.VerifyCapture(cap1.ID); err != nil {
		t.Fatalf("retry after correction: %v", err)
	}
}

func TestPublishingSnapshotSupersedesPreviousVersion(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	b := capture.IngestBatch{Label: "snap", Source: "test", QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
	}}
	cap1, _, err := svc.IngestCapture(b)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := svc.AddAnchor(cap1.ID, model.TrustAnchor{Zone: "example.com", KeyTag: 1, Algorithm: 8, PublicKey: "key"}); err != nil {
		t.Fatalf("anchor: %v", err)
	}
	if _, err := svc.VerifyCapture(cap1.ID); err != nil {
		t.Fatalf("verify: %v", err)
	}
	first, err := svc.PublishSnapshot(cap1.ID, "first")
	if err != nil {
		t.Fatalf("publish first: %v", err)
	}
	second, err := svc.PublishSnapshot(cap1.ID, "second")
	if err != nil {
		t.Fatalf("publish second: %v", err)
	}
	if first.State != model.SnapshotPublished || second.State != model.SnapshotPublished {
		t.Fatalf("published states: first=%s second=%s", first.State, second.State)
	}
	snaps, err := svc.ListSnapshots(cap1.ID)
	if err != nil {
		t.Fatalf("list snapshots: %v", err)
	}
	var live int
	for _, snap := range snaps {
		if snap.State == model.SnapshotPublished {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("expected one live snapshot, got %d: %+v", live, snaps)
	}
}

// TestParseQuery validates query line parsing and name encoding rejection.
func TestParseQuery(t *testing.T) {
	name, qtype, err := capture.ParseQueryName("nx.example.com. IN A")
	if err != nil || name != "nx.example.com" || qtype != "A" {
		t.Fatalf("parse failed: %v %s %s", err, name, qtype)
	}
	if _, _, err := capture.ParseQueryName("bad..name. IN A"); err == nil {
		t.Fatal("empty label should be rejected")
	}
	if err := capture.ValidateName("a." + string(make([]byte, 300))); err == nil {
		t.Fatal("overlong name should be rejected")
	}
}

// itoa is a tiny int64 formatter for test record lines.
func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [32]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// newTestStore opens a store on a temp file for tests that do not need
// restart semantics.
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}
