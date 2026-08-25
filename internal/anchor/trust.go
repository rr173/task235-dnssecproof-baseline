// Package anchor manages trust anchors and rebuilds the delegation path from
// a configured DNSKEY anchor down to the zone that should have emitted the
// negative answer.
package anchor

import (
	"fmt"
	"sort"
	"strings"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

// Trust holds the set of active trust anchors for a capture.
type Trust struct {
	Anchors []model.TrustAnchor
}

// NewTrust filters a slice of anchors to the active ones and sorts them by
// zone so chain reconstruction visits parents before children.
func NewTrust(anchors []model.TrustAnchor) *Trust {
	active := make([]model.TrustAnchor, 0, len(anchors))
	for _, a := range anchors {
		if a.Active {
			active = append(active, a)
		}
	}
	sort.Slice(active, func(i, j int) bool {
		return len(active[i].Zone) < len(active[j].Zone)
	})
	return &Trust{Anchors: active}
}

// RootZones returns the zone names the operator has anchored, e.g. ["."].
func (t *Trust) RootZones() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range t.Anchors {
		z := capture.CanonicalName(a.Zone)
		if !seen[z] {
			seen[z] = true
			out = append(out, z)
		}
	}
	sort.Strings(out)
	return out
}

// ZoneAnchored reports whether the capture trusts the given zone directly.
func (t *Trust) ZoneAnchored(zone string) bool {
	cz := capture.CanonicalName(zone)
	for _, a := range t.Anchors {
		if capture.CanonicalName(a.Zone) == cz {
			return true
		}
	}
	return false
}

// ValidateAnchor rejects anchors whose zone name is not a legal domain name
// and whose public key is empty.
func ValidateAnchor(a model.TrustAnchor) error {
	if err := capture.ValidateName(a.Zone); err != nil {
		return err
	}
	if a.PublicKey == "" {
		return fmt.Errorf("trust anchor %s has an empty public key", a.Zone)
	}
	if a.KeyTag == 0 {
		return fmt.Errorf("trust anchor %s has key tag 0", a.Zone)
	}
	return nil
}

// Delegation finds the DS record that proves a delegation from parent to
// child, if the capture carries one. The child must have a DNSKEY for the
// proof to continue.
func Delegation(cls *capture.Classify, child string) (model.DNSRecord, bool) {
	parent := capture.Parent(child)
	if parent == "." {
		return model.DNSRecord{}, false
	}
	ds := cls.RecordsOf(parent, model.TypeDS)
	for _, d := range ds {
		if strings.Contains(d.RData, child) {
			return d, true
		}
	}
	return model.DNSRecord{}, false
}
