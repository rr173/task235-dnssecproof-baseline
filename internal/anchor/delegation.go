package anchor

import (
	"strings"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

// RebuildChain reconstructs the delegation path from the trust anchor down to
// the zone that owns the queried name (the deepest zone with SOA/DNSKEY
// records that is a prefix of the query). Every step is recorded as a
// ChainLink so the operator can see exactly where the negative proof breaks.
//
// The walk goes from the anchor zone down label by label, stopping once it
// reaches the owner zone of the queried name: negative answers are proven by
// that zone's NSEC/NSEC3 records, not by the (non-zone) queried name itself.
// A delegation loop (a zone revisited during the walk) aborts with
// ErrDelegationLoop.
func RebuildChain(tr *Trust, cls *capture.Classify, queryName string) ([]model.ChainLink, error) {
	canon := capture.CanonicalName(queryName)
	roots := tr.RootZones()
	if len(roots) == 0 {
		return nil, model.ErrEmptyCapture
	}
	// Start from the deepest anchored zone that is a prefix of the queried
	// name; fall back to the root anchor.
	start := roots[0]
	for _, r := range roots {
		if isPrefix(r, canon) && len(r) >= len(start) {
			start = r
		}
	}
	// The walk target is the deepest real zone on the path to the queried
	// name: the closest encloser zone with SOA/DNSKEY records.
	target := capture.ZoneOf(canon, cls.Zones)
	if capture.CanonicalName(target) == "." || len(capture.CanonicalName(target)) < len(capture.CanonicalName(start)) {
		target = start
	}

	var links []model.ChainLink
	seen := map[string]bool{}
	zone := start
	for {
		if seen[zone] {
			return nil, model.ErrDelegationLoop
		}
		seen[zone] = true

		link := model.ChainLink{
			Zone:      zone,
			State:     model.ChainCandidate,
			HasDNSKEY: cls.HasType(zone, model.TypeDNSKEY),
			HasSOA:    cls.HasType(zone, model.TypeSOA),
			HasNSEC:   cls.HasType(zone, model.TypeNSEC),
			HasNSEC3:  cls.HasType(zone, model.TypeNSEC3),
		}
		// Delegation from parent is proven by a DS record whose rdata names
		// the child zone. The anchored start zone needs no parent DS: it is
		// trusted directly by the operator.
		ds, ok := Delegation(cls, zone)
		link.Delegated = ok || zone == start || (zone == target && link.HasDNSKEY)
		if zone == start {
			link.Issues = append(link.Issues, "anchored directly by trust anchor; no parent DS required")
		} else if ok {
			link.Issues = append(link.Issues, "delegation proven by DS: "+ds.RData)
		} else {
			link.Issues = append(link.Issues, "missing DS at parent "+capture.Parent(zone))
		}
		links = append(links, link)

		if zone == target {
			break
		}
		// Descend one label toward the target zone.
		next := nextZone(zone, target)
		if next == zone {
			break
		}
		zone = next
	}
	return links, nil
}

// nextZone returns the immediate child of zone on the path toward canon.
// "example.com" with canon "a.b.example.com" yields "b.example.com".
func nextZone(zone, canon string) string {
	cz := capture.CanonicalName(zone)
	cc := capture.CanonicalName(canon)
	if cz == cc {
		return cz
	}
	rest := strings.TrimSuffix(cc, "."+cz)
	idx := strings.LastIndex(rest, ".")
	if idx < 0 {
		return rest + "." + cz
	}
	return rest[idx+1:] + "." + cz
}

func isPrefix(parent, name string) bool {
	cp := capture.CanonicalName(parent)
	cn := capture.CanonicalName(name)
	if cp == "." {
		return true
	}
	return cn == cp || strings.HasSuffix(cn, "."+cp)
}
