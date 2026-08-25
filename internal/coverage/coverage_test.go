package coverage

import (
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

func TestNSEC3WrapAndZeroLengthIntervals(t *testing.T) {
	if !hashInInterval("00", "F0", "10") {
		t.Fatal("wrapped interval should include values after owner")
	}
	if !hashInInterval("10", "F0", "10") {
		t.Fatal("wrapped interval should include its next endpoint")
	}
	if hashInInterval("80", "F0", "10") {
		t.Fatal("wrapped interval should exclude the middle gap")
	}
	if hashInInterval("AA", "AA", "AA") {
		t.Fatal("zero-length interval cannot cover a hash")
	}
}

func TestNSECCoverageHandlesCanonicalOrderWrap(t *testing.T) {
	intervals := NewNSECIntervals([]model.DNSRecord{{Name: "z.example.com", Type: model.TypeNSEC, RData: "a.example.com. NS"}})
	if _, ok := CoverNSEC(intervals, "a.example.com"); !ok {
		t.Fatal("wrapped NSEC interval must include its next endpoint")
	}
	if _, ok := CoverNSEC(intervals, "zz.example.com"); !ok {
		t.Fatal("wrapped NSEC interval must include names after its owner")
	}
	if _, ok := CoverNSEC(intervals, "m.example.com"); ok {
		t.Fatal("middle of a wrapped gap must not be covered")
	}
}

func TestWildcardENTAndClosestEncloser(t *testing.T) {
	intervals := NewNSECIntervals([]model.DNSRecord{{Name: "example.com", Type: model.TypeNSEC, RData: "child.a.example.com. NS"}})
	ent := CheckEmptyNonTerminal(intervals, "a.example.com")
	if !ent.Proven || ent.Kind != "ent" {
		t.Fatalf("expected ENT proof, got %+v", ent)
	}
	wildcard := CheckWildcard(intervals, "example.com", "*.example.com")
	if wildcard.Proven {
		t.Fatalf("wildcard at a different owner must not be proven: %+v", wildcard)
	}
	cls := capture.NewClassify([]model.DNSRecord{{Name: "example.com", Type: model.TypeSOA}})
	if got := ClosestEncloser(cls, "a.b.example.com"); got != "example.com" {
		t.Fatalf("closest encloser = %q, want example.com", got)
	}
}

func TestHashNameRejectsUnsupportedAlgorithm(t *testing.T) {
	if _, err := HashName("example.com", 2, 0, "-"); err == nil {
		t.Fatal("unsupported NSEC3 algorithm must be rejected")
	}
	first, err := HashName("Example.COM.", 1, 0, "-")
	if err != nil || first == "" {
		t.Fatalf("valid hash failed: %q %v", first, err)
	}
}
