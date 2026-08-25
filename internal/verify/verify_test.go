package verify

import (
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

func TestVerifySetOnlyChecksSignaturesWithCoveredRecords(t *testing.T) {
	cls := capture.NewClassify([]model.DNSRecord{
		{Name: "example.com", Type: model.TypeSOA},
		{Name: "example.com", Type: model.TypeRRSIG, RData: "SOA 8 2 3600 200 100 1 example.com. sig", Signer: "example.com", Inception: 100, Expiration: 200},
		{Name: "orphan.example.com", Type: model.TypeRRSIG, RData: "A 8 2 3600 200 100 1 example.com. sig", Signer: "example.com", Inception: 100, Expiration: 200},
	})
	checks := VerifySet(cls, 150, 0)
	if len(checks) != 1 || !checks[0].Valid || checks[0].CoveredType != "SOA" {
		t.Fatalf("unexpected signature checks: %+v", checks)
	}
	covered := CoveredRecords(cls, cls.RRSIGs[0])
	if len(covered) != 1 || covered[0].Type != model.TypeSOA {
		t.Fatalf("covered records = %+v", covered)
	}
}

func TestInferSkewAndAdjustUseSignedWindow(t *testing.T) {
	d := InferSkew(100, 200, 260)
	if d.MeasuredSeconds != 60 || d.Direction != "ahead" || d.Skewed {
		t.Fatalf("unexpected boundary skew: %+v", d)
	}
	if _, _, valid := Adjust(100, 200, 260); !valid {
		t.Fatal("adjusted expired signature should be valid")
	}
	if got := Describe(InferSkew(300, 400, 100)); got == "no meaningful clock skew inferred" {
		t.Fatal("future-dated signature should produce a skew description")
	}
}
