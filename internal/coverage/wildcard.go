package coverage

import (
	"strings"

	"task235-dnssecproof/internal/capture"
)

// WildcardCheck models the outcome of the two remaining negative-answer
// cases beyond plain NXDOMAIN coverage: empty non-terminals (ENT) and
// wildcard synthesis for NODATA answers.
type WildcardCheck struct {
	Kind       string `json:"kind"` // "ent" | "wildcard" | "closest-encloser"
	Name       string `json:"name"`
	Proven     bool   `json:"proven"`
	Detail     string `json:"detail"`
}

// CheckEmptyNonTerminal decides whether an empty non-terminal is proven by a
// covering NSEC interval: an ENT is a name that is not a zone apex, has no
// records of its own, but has descendants. Its existence is proven by an NSEC
// whose owner is a strict ancestor and whose next name is a strict descendant.
func CheckEmptyNonTerminal(intervals []NSECInterval, name string) WildcardCheck {
	cn := capture.CanonicalName(name)
	for _, iv := range intervals {
		ownerIsAncestor := isStrictAncestor(iv.Owner, cn)
		nextIsDescendant := isStrictDescendant(iv.Next, cn)
		if ownerIsAncestor && nextIsDescendant {
			return WildcardCheck{
				Kind:   "ent",
				Name:   cn,
				Proven: true,
				Detail: "NSEC (" + iv.Owner + ", " + iv.Next + "] spans the empty non-terminal " + cn,
			}
		}
	}
	return WildcardCheck{Kind: "ent", Name: cn, Proven: false, Detail: "no NSEC interval spans the empty non-terminal"}
}

// CheckWildcard decides whether a synthesized wildcard answer is proven by an
// NSEC at the wildcard's own label (the wildcard proves no closer match at
// that level exists).
func CheckWildcard(intervals []NSECInterval, closestEncloser string, wildcardOwner string) WildcardCheck {
	wc := capture.CanonicalName(wildcardOwner)
	for _, iv := range intervals {
		if capture.CanonicalName(iv.Owner) == wc {
			return WildcardCheck{
				Kind:   "wildcard",
				Name:   wc,
				Proven: true,
				Detail: "NSEC at " + wc + " proves the wildcard is the closest match below " + closestEncloser,
			}
		}
	}
	return WildcardCheck{Kind: "wildcard", Name: wc, Proven: false, Detail: "no NSEC proves the wildcard"}
}

// ClosestEncloser walks up the queried name until it finds a name that has
// records in the classification; that is the closest encloser used by both
// NSEC and NSEC3 negative proofs.
func ClosestEncloser(cls *capture.Classify, name string) string {
	cn := capture.CanonicalName(name)
	cur := cn
	for {
		if _, ok := cls.ByOwner[cur]; ok {
			return cur
		}
		parent := capture.Parent(cur)
		if parent == cur {
			return "."
		}
		cur = parent
	}
}

// isStrictAncestor reports whether parent is a strict prefix of name in the
// label tree.
func isStrictAncestor(parent, name string) bool {
	p := capture.CanonicalName(parent)
	n := capture.CanonicalName(name)
	return n != p && strings.HasSuffix(n, "."+p)
}

// isStrictDescendant reports whether child is a strict suffix extension of
// name (name is an ancestor of child).
func isStrictDescendant(child, name string) bool {
	c := capture.CanonicalName(child)
	n := capture.CanonicalName(name)
	return c != n && strings.HasSuffix(c, "."+n)
}
