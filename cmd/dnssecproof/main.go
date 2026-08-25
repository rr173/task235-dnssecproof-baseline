// Command dnssecproof is the entry point of the DNSSEC negative-answer
// proof-chain diagnosis service. It supports a long-running HTTP server and a
// --smoke-test mode that exercises the full data loop and verifies
// persistence and restart recovery.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/httpapi"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/service"
	"task235-dnssecproof/internal/store"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	dbPath := flag.String("db", "dnssecproof.db", "SQLite database path")
	smoke := flag.Bool("smoke-test", false, "run self-test loop and exit")
	flag.Parse()

	if *smoke {
		if err := runSmokeTest(*dbPath); err != nil {
			log.Fatalf("smoke-test failed: %v", err)
		}
		fmt.Println("smoke-test: OK")
		os.Exit(0)
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := service.New(st)
	srv := httpapi.New(svc, *addr)
	log.Printf("dnssecproof listening on %s (db=%s)", *addr, *dbPath)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// runSmokeTest builds a broken capture (missing covering NSEC3), verifies it
// to surface the gap, ingests the same query with the covering record added,
// verifies the now-complete negative proof, publishes a snapshot, seals the
// batch, then closes and reopens the database to prove persistence and
// restart recovery.
func runSmokeTest(dbPath string) error {
	_ = os.Remove(dbPath)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	st, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	svc := service.New(st)

	// Signature validity window: from yesterday to tomorrow, so checks run at
	// "now" stay inside the window regardless of when the smoke test executes.
	inc := time.Now().Add(-48 * time.Hour).Unix()
	exp := time.Now().Add(48 * time.Hour).Unix()
	soaRRSIG := fmt.Sprintf("example.com. 3600 IN RRSIG SOA 8 2 3600 %d %d 12345 example.com. dGVzdA==", exp, inc)
	dnskeyRRSIG := fmt.Sprintf("example.com. 3600 IN RRSIG DNSKEY 8 2 3600 %d %d 12345 example.com. dGVzdA==", exp, inc)
	nsec3RRSIG := fmt.Sprintf("example.com. 3600 IN RRSIG NSEC3 8 2 3600 %d %d 12345 example.com. dGVzdA==", exp, inc)

	// 1. Broken capture: NXDOMAIN for nx.example.com but no NSEC/NSEC3 record
	// covers the queried name.
	brokenBatch := capture.IngestBatch{
		Label:     "broken-nxdomain",
		Source:    "packet-capture-001",
		QueryLine: "nx.example.com. IN A",
		Records: []string{
			"example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2026082301 7200 900 1209600 3600",
			"example.com. 3600 IN DNSKEY 257 3 8 AwEAAaGutE2XWkXp1GzqQ8GvJ9u1Lk==",
			soaRRSIG,
			dnskeyRRSIG,
		},
	}
	brokenCap, dup, err := svc.IngestCapture(brokenBatch)
	if err != nil {
		return fmt.Errorf("ingest broken: %w", err)
	}
	if dup {
		return fmt.Errorf("unexpected duplicate on first ingest")
	}
	if _, err := svc.AddAnchor(brokenCap.ID, anchorFor("example.com")); err != nil {
		return fmt.Errorf("add anchor: %w", err)
	}
	brokenProof, err := svc.VerifyCapture(brokenCap.ID)
	if err != nil {
		return fmt.Errorf("verify broken: %w", err)
	}
	if brokenProof.ChainState != "broken" {
		return fmt.Errorf("expected broken chain, got %s (%s)", brokenProof.ChainState, brokenProof.Verdict)
	}

	// 2. Complete capture: same query now accompanied by the covering NSEC3
	// record. The interval (0000...0, vvvv...v] spans the whole base32hex
	// hash space, so nx.example.com's hash is covered deterministically.
	completeBatch := capture.IngestBatch{
		Label:     "complete-nxdomain",
		Source:    "packet-capture-001",
		QueryLine: "nx.example.com. IN A",
		Records: []string{
			"example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2026082301 7200 900 1209600 3600",
			"example.com. 3600 IN DNSKEY 257 3 8 AwEAAaGutE2XWkXp1GzqQ8GvJ9u1Lk==",
			// Covering NSEC3: owner is the minimum hash, next is the maximum.
			"00000000000000000000000000000000 3600 IN NSEC3 1 0 0 - vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv NS SOA RRSIG DNSKEY",
			soaRRSIG,
			dnskeyRRSIG,
			nsec3RRSIG,
			"00000000000000000000000000000000 3600 IN RRSIG NSEC3 8 2 3600 " + fmt.Sprintf("%d %d 12345 example.com. dGVzdA==", exp, inc),
		},
	}
	completeCap, _, err := svc.IngestCapture(completeBatch)
	if err != nil {
		return fmt.Errorf("ingest complete: %w", err)
	}
	if _, err := svc.AddAnchor(completeCap.ID, anchorFor("example.com")); err != nil {
		return fmt.Errorf("add anchor complete: %w", err)
	}
	completeProof, err := svc.VerifyCapture(completeCap.ID)
	if err != nil {
		return fmt.Errorf("verify complete: %w", err)
	}
	if completeProof.ChainState != "complete" {
		return fmt.Errorf("expected complete chain, got %s (%s)", completeProof.ChainState, completeProof.Verdict)
	}

	// 3. Publish a diagnosis snapshot and seal the confirmed batch.
	snap, err := svc.PublishSnapshot(completeCap.ID, "")
	if err != nil {
		return fmt.Errorf("publish snapshot: %w", err)
	}
	if snap.State != "published" {
		return fmt.Errorf("snapshot not published: %s", snap.State)
	}
	sealed, err := svc.SealCapture(completeCap.ID)
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if sealed.State != "sealed" {
		return fmt.Errorf("batch not sealed: %s", sealed.State)
	}

	// 4. Close and reopen to verify persistence / restart recovery.
	if err := st.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	st2, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("reopen: %w", err)
	}
	defer st2.Close()
	svc2 := service.New(st2)
	caps, err := st2.ListCaptures()
	if err != nil {
		return fmt.Errorf("list after reopen: %w", err)
	}
	if len(caps) != 2 {
		return fmt.Errorf("expected 2 captures after reopen, got %d", len(caps))
	}
	recs, err := st2.ListRecords(completeCap.ID)
	if err != nil {
		return fmt.Errorf("records after reopen: %w", err)
	}
	if len(recs) == 0 {
		return fmt.Errorf("no records persisted after reopen")
	}
	// Re-verify the still-open (unsealed) broken batch after restart to prove
	// that unfinished chain verification resumes and stays reproducible; the
	// sealed batch correctly refuses re-verification.
	reopenProof, err := svc2.VerifyCapture(brokenCap.ID)
	if err != nil {
		return fmt.Errorf("re-verify broken after reopen: %w", err)
	}
	if reopenProof.ChainState != "broken" {
		return fmt.Errorf("re-verified broken batch changed verdict: %s", reopenProof.ChainState)
	}
	if _, err := svc2.VerifyCapture(completeCap.ID); err == nil {
		return fmt.Errorf("sealed batch must refuse re-verification")
	}
	snaps, err := st2.ListSnapshots(completeCap.ID)
	if err != nil {
		return fmt.Errorf("snapshots after reopen: %w", err)
	}
	if len(snaps) == 0 {
		return fmt.Errorf("no snapshots persisted after reopen")
	}
	return nil
}

func anchorFor(zone string) model.TrustAnchor {
	return model.TrustAnchor{Zone: zone, KeyTag: 12345, Algorithm: 8, PublicKey: "AwEAAaGutE2XWkXp1GzqQ8GvJ9u1Lk=="}
}
