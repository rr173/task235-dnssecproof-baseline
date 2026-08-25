package coverage

import (
	"crypto/sha1"
	"encoding/base32"
	"fmt"
	"sort"
	"strings"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

// base32hex encoding used by NSEC3 (RFC 5155): alphabet 0-9 A-V, no padding.
var base32hex = base32.NewEncoding("0123456789ABCDEFGHIJKLMNOPQRSTUV").
	WithPadding(base32.NoPadding)

// NSEC3Interval is a single NSEC3 record interpreted as a hash-space
// interval (owner_hash, next_hash].
type NSEC3Interval struct {
	OwnerHash  string // base32hex hash of the owner name
	NextHash   string // base32hex hash of the next name
	Algorithm  uint8
	Iterations uint16
	Salt       string // hex salt, "" for no salt
	Types      []string
}

// NewNSEC3Intervals converts stored NSEC3 records into hash intervals.
func NewNSEC3Intervals(recs []model.DNSRecord) []NSEC3Interval {
	var out []NSEC3Interval
	for _, r := range recs {
		alg, _, iter, salt, err := capture.NSEC3Params(r)
		if err != nil {
			continue
		}
		if alg != 1 || iter != 0 {
			continue
		}
		out = append(out, NSEC3Interval{
			OwnerHash:  strings.ToLower(capture.CanonicalName(r.Name)),
			NextHash:   capture.NSEC3Next(r),
			Algorithm:  alg,
			Iterations: iter,
			Salt:       salt,
			Types:      capture.TypeBits(r),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].OwnerHash) < strings.ToLower(out[j].OwnerHash)
	})
	return out
}

// HashName computes the NSEC3 hash of a canonical name with the given
// algorithm, iterations and salt per RFC 5155.
func HashName(name string, algorithm uint8, iterations uint16, saltHex string) (string, error) {
	if algorithm != 1 {
		return "", fmt.Errorf("unsupported NSEC3 hash algorithm %d (only SHA-1=1)", algorithm)
	}
	canon := capture.CanonicalName(name)
	wire := canonicalWire(canon)
	var prev []byte
	salt := decodeSalt(saltHex)
	for i := uint16(0); i <= iterations; i++ {
		h := sha1.New()
		h.Write(prev)
		h.Write(wire)
		h.Write(salt)
		prev = h.Sum(nil)
	}
	return strings.ToLower(base32hex.EncodeToString(prev)), nil
}

// canonicalWire renders a canonical name in DNS wire format (label length
// prefixed, root as a single zero octet).
func canonicalWire(name string) []byte {
	if name == "." {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out
}

// decodeSalt converts a hex salt to bytes; an empty or "-" salt means none.
func decodeSalt(hexSalt string) []byte {
	s := strings.TrimPrefix(strings.ToLower(hexSalt), "0x")
	if s == "" || s == "-" {
		return nil
	}
	var out []byte
	for i := 0; i+1 < len(s); i += 2 {
		var b byte
		fmt.Sscanf(s[i:i+2], "%02x", &b)
		out = append(out, b)
	}
	return out
}

// CoverNSEC3 reports whether the queried name's NSEC3 hash falls inside any
// interval, matching the first interval whose (owner, next] wraps the hash.
func CoverNSEC3(intervals []NSEC3Interval, name string) (NSEC3Interval, bool) {
	cn := capture.CanonicalName(name)
	for _, iv := range intervals {
		h, err := HashName(cn, iv.Algorithm, iv.Iterations, iv.Salt)
		if err != nil {
			continue
		}
		if hashInInterval(h, iv.OwnerHash, iv.NextHash) {
			return iv, true
		}
	}
	return NSEC3Interval{}, false
}

// hashInInterval reports whether hash h lies in (owner, next] in lexicographic
// hash space, including wraparound when next <= owner.
func hashInInterval(h, owner, next string) bool {
	lo, hi, mid := owner, next, h
	switch {
	case lo < hi:
		return mid > lo && mid <= hi
	case lo > hi:
		return mid > lo || mid <= hi
	default:
		// Zero-length interval cannot cover anything.
		return false
	}
}

// DescribeNSEC3 renders the hash-space verdict.
func DescribeNSEC3(iv NSEC3Interval, name string) string {
	h, _ := HashName(capture.CanonicalName(name), iv.Algorithm, iv.Iterations, iv.Salt)
	return fmt.Sprintf("name hash %s falls in NSEC3 interval (%s, %s]", h, iv.OwnerHash, iv.NextHash)
}
