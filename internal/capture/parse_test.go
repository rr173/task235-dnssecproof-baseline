package capture

import (
	"strings"
	"testing"

	"task235-dnssecproof/internal/model"
)

func TestParseRecordExtractsRRSIGAndNSECFields(t *testing.T) {
	sig, err := ParseRecord("Example.COM. 300 IN RRSIG SOA 8 2 300 200 100 42 Example.COM. Zg==")
	if err != nil {
		t.Fatalf("parse RRSIG: %v", err)
	}
	if sig.Name != "example.com" || sig.Signer != "example.com" || sig.Expiration != 200 || sig.Inception != 100 {
		t.Fatalf("unexpected RRSIG normalization: %+v", sig)
	}

	nsec, err := ParseRecord("example.com. 60 IN NSEC next.example.com. A NS")
	if err != nil || NSECNext(nsec) != "next.example.com" || len(TypeBits(nsec)) != 2 {
		t.Fatalf("unexpected NSEC parse: rec=%+v err=%v bits=%v", nsec, err, TypeBits(nsec))
	}
	n3, err := ParseRecord("HASH 60 IN NSEC3 1 0 2 abcd NEXT NS SOA")
	if err != nil {
		t.Fatalf("parse NSEC3: %v", err)
	}
	alg, flags, iter, salt, err := NSEC3Params(n3)
	if err != nil || alg != 1 || flags != 0 || iter != 2 || salt != "abcd" || NSEC3Next(n3) != "next" {
		t.Fatalf("unexpected NSEC3 fields: alg=%d flags=%d iter=%d salt=%q next=%q err=%v", alg, flags, iter, salt, NSEC3Next(n3), err)
	}
}

func TestFingerprintIsOrderIndependentAndResolveSkipsComments(t *testing.T) {
	a, recordsA, err := Resolve(IngestBatch{QueryLine: "NX.Example.COM. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
		"; ignored comment",
	}})
	if err != nil || len(recordsA) != 1 {
		t.Fatalf("resolve A: cap=%+v records=%d err=%v", a, len(recordsA), err)
	}
	b, recordsB, err := Resolve(IngestBatch{QueryLine: "nx.example.com. IN A", Records: []string{
		"example.com. 60 IN SOA ns.example.com. hostmaster.example.com. 1 2 3 4 5",
	}})
	if err != nil || a.Fingerprint != b.Fingerprint {
		t.Fatalf("canonical fingerprints differ: %q vs %q", a.Fingerprint, b.Fingerprint)
	}
	if Fingerprint(a.QueryName, a.QueryType, recordsA) != Fingerprint(b.QueryName, b.QueryType, recordsB) {
		t.Fatal("equivalent captures must have the same fingerprint")
	}
	if err := ValidateName(strings.Repeat("a", 64) + ".example.com"); err == nil {
		t.Fatal("63-octet label limit was not enforced")
	}
	if model.TypeSOA != recordsA[0].Type {
		t.Fatalf("unexpected record type %s", recordsA[0].Type)
	}
}
