// Package coverage decides whether NSEC/NSEC3 records cover the queried name
// in canonical DNS order space, which is what makes an NXDOMAIN answer
// provably negative.
package coverage

import (
	"fmt"
	"sort"
	"strings"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

// CanonicalOrder compares two canonical names in DNSSEC canonical order:
// labels are compared right-to-left (root label first), byte-wise. Returns
// -1, 0 or 1. This is the order space in which NSEC intervals live.
func CanonicalOrder(a, b string) int {
	ca := splitLabels(capture.CanonicalName(a))
	cb := splitLabels(capture.CanonicalName(b))
	// Compare from the root label outward: reverse the label slices.
	i, j := len(ca)-1, len(cb)-1
	for i >= 0 && j >= 0 {
		if ca[i] < cb[j] {
			return -1
		}
		if ca[i] > cb[j] {
			return 1
		}
		i--
		j--
	}
	switch {
	case i < 0 && j < 0:
		return 0
	case i < 0:
		return -1
	default:
		return 1
	}
}

// splitLabels splits a canonical name into its labels; the root name "."
// yields an empty slice.
func splitLabels(name string) []string {
	if name == "." {
		return nil
	}
	return strings.Split(name, ".")
}

// NSECInterval is a single NSEC record interpreted as an interval
// (owner, next] in canonical order space.
type NSECInterval struct {
	Owner string
	Next  string
	Types []string
}

// NewNSECIntervals converts stored NSEC records into intervals, dropping
// records with an unparseable next field.
func NewNSECIntervals(recs []model.DNSRecord) []NSECInterval {
	var out []NSECInterval
	for _, r := range recs {
		next := capture.NSECNext(r)
		if next == "" {
			continue
		}
		out = append(out, NSECInterval{
			Owner: capture.CanonicalName(r.Name),
			Next:  next,
			Types: capture.TypeBits(r),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return CanonicalOrder(out[i].Owner, out[j].Owner) < 0
	})
	return out
}

// CoverNSEC reports whether any NSEC interval covers name, and if so which
// one. A name is covered when owner < name <= next in canonical order.
func CoverNSEC(intervals []NSECInterval, name string) (NSECInterval, bool) {
	cn := capture.CanonicalName(name)
	for _, iv := range intervals {
		// An NSEC at the same owner as the queried name proves the name
		// EXISTS, which is not a negative answer; skip it.
		if CanonicalOrder(iv.Owner, cn) == 0 {
			continue
		}
		afterOwner := CanonicalOrder(iv.Owner, cn) < 0
		beforeNext := CanonicalOrder(cn, iv.Next) <= 0
		wraps := CanonicalOrder(iv.Owner, iv.Next) > 0
		if (afterOwner && beforeNext) || (wraps && (afterOwner || beforeNext)) {
			return iv, true
		}
	}
	return NSECInterval{}, false
}

// DescribeNSEC renders the interval verdict for diagnostics.
func DescribeNSEC(iv NSECInterval, name string) string {
	return fmt.Sprintf("name %s falls in NSEC interval (%s, %s]", capture.CanonicalName(name), iv.Owner, iv.Next)
}
