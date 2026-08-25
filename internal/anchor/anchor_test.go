package anchor

import (
	"errors"
	"testing"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

func TestTrustFiltersInactiveAnchorsAndValidatesFields(t *testing.T) {
	trust := NewTrust([]model.TrustAnchor{
		{Zone: "example.com", Active: true},
		{Zone: "inactive.example", Active: false},
	})
	if len(trust.RootZones()) != 1 || !trust.ZoneAnchored("EXAMPLE.COM.") {
		t.Fatalf("unexpected active anchors: %+v", trust.RootZones())
	}
	if err := ValidateAnchor(model.TrustAnchor{Zone: "example.com", KeyTag: 1, PublicKey: "key"}); err != nil {
		t.Fatalf("valid anchor rejected: %v", err)
	}
	if err := ValidateAnchor(model.TrustAnchor{Zone: "example.com", KeyTag: 0, PublicKey: "key"}); err == nil {
		t.Fatal("zero key tag must be rejected")
	}
}

func TestRebuildChainRecordsDelegationSteps(t *testing.T) {
	records := []model.DNSRecord{
		{Name: "example.com", Type: model.TypeSOA},
		{Name: "example.com", Type: model.TypeDNSKEY},
		{Name: "com", Type: model.TypeDS, RData: "example.com. 12345 8 2 digest"},
		{Name: "child.example.com", Type: model.TypeSOA},
		{Name: "child.example.com", Type: model.TypeDNSKEY},
		{Name: "example.com", Type: model.TypeDS, RData: "child.example.com. 12345 8 2 digest"},
	}
	cls := capture.NewClassify(records)
	links, err := RebuildChain(NewTrust([]model.TrustAnchor{{Zone: "com", Active: true}}), cls, "nx.child.example.com")
	if err != nil {
		t.Fatalf("rebuild chain: %v", err)
	}
	if len(links) != 3 || links[0].Zone != "com" || links[1].Zone != "example.com" || links[2].Zone != "child.example.com" {
		t.Fatalf("unexpected chain: %+v", links)
	}
	if !links[1].Delegated || !links[2].Delegated {
		t.Fatalf("delegation links not proven: %+v", links)
	}
	if !errors.Is(ValidateAnchor(model.TrustAnchor{Zone: "bad..name", KeyTag: 1, PublicKey: "k"}), model.ErrInvalidName) {
		t.Fatal("invalid anchor name should preserve ErrInvalidName")
	}
}
