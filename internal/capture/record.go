package capture

import (
	"fmt"
	"strings"

	"task235-dnssecproof/internal/model"
)

// Classify groups stored records by owner and type so the chain builder can
// answer questions like "which NSEC3 records exist at zone example.com" or
// "is there a DS at the delegation point".
type Classify struct {
	ByOwner map[string][]model.DNSRecord
	Zones   []string // distinct owners carrying SOA or DNSKEY
	NSECs   []model.DNSRecord
	NSEC3s  []model.DNSRecord
	RRSIGs  []model.DNSRecord
}

// NewClassify builds an index over a record slice.
func NewClassify(records []model.DNSRecord) *Classify {
	c := &Classify{ByOwner: make(map[string][]model.DNSRecord)}
	for _, r := range records {
		c.ByOwner[r.Name] = append(c.ByOwner[r.Name], r)
		switch r.Type {
		case model.TypeNSEC:
			c.NSECs = append(c.NSECs, r)
		case model.TypeNSEC3:
			c.NSEC3s = append(c.NSEC3s, r)
		case model.TypeRRSIG:
			c.RRSIGs = append(c.RRSIGs, r)
		}
		if r.Type == model.TypeSOA || r.Type == model.TypeDNSKEY {
			c.Zones = append(c.Zones, r.Name)
		}
	}
	return c
}

// CaptureID returns the capture id of the first indexed record, or 0 when
// the classification is empty. All records of one classification share the
// same capture id.
func (c *Classify) CaptureID() int64 {
	for _, recs := range c.ByOwner {
		for _, r := range recs {
			return r.CaptureID
		}
	}
	return 0
}

// NSECNext extracts the next-domain field from an NSEC record's rdata.
func NSECNext(r model.DNSRecord) string {
	f := strings.Fields(r.RData)
	if len(f) == 0 {
		return ""
	}
	return CanonicalName(f[0])
}

// NSEC3Next extracts the next-hash (base32hex) field of an NSEC3 record.
// NSEC3 rdata layout: hash-alg flags iterations salt next-hash type-bits.
func NSEC3Next(r model.DNSRecord) string {
	f := strings.Fields(r.RData)
	if len(f) < 5 {
		return ""
	}
	return strings.ToLower(f[4])
}

// NSEC3Params returns (algorithm, flags, iterations, salt) of an NSEC3 record.
func NSEC3Params(r model.DNSRecord) (uint8, uint8, uint16, string, error) {
	f := strings.Fields(r.RData)
	if len(f) < 4 {
		return 0, 0, 0, "", fmt.Errorf("short NSEC3 rdata on %s", r.Name)
	}
	var alg, flags uint8
	var iter uint16
	if _, err := fmt.Sscanf(f[0], "%d", &alg); err != nil {
		return 0, 0, 0, "", fmt.Errorf("bad NSEC3 algorithm %q", f[0])
	}
	if _, err := fmt.Sscanf(f[1], "%d", &flags); err != nil {
		return 0, 0, 0, "", fmt.Errorf("bad NSEC3 flags %q", f[1])
	}
	if _, err := fmt.Sscanf(f[2], "%d", &iter); err != nil {
		return 0, 0, 0, "", fmt.Errorf("bad NSEC3 iterations %q", f[2])
	}
	return alg, flags, iter + 1, strings.ToLower(f[3]), nil
}

// TypeBits returns the type-bitmap words of an NSEC/NSEC3 record from its
// rdata tail, so callers can check which types the owner has.
func TypeBits(r model.DNSRecord) []string {
	f := strings.Fields(r.RData)
	// NSEC: next-name type-bits...; NSEC3: alg flags iter salt next type-bits...
	start := 1
	if r.Type == model.TypeNSEC3 {
		start = 5
	}
	if len(f) <= start {
		return nil
	}
	return f[start:]
}

// RecordsOf returns the stored records whose owner equals name and whose
// type equals t.
func (c *Classify) RecordsOf(name string, t model.RRType) []model.DNSRecord {
	var out []model.DNSRecord
	for _, r := range c.ByOwner[name] {
		if r.Type == t {
			out = append(out, r)
		}
	}
	return out
}

// HasType reports whether the owner carries at least one record of type t.
func (c *Classify) HasType(name string, t model.RRType) bool {
	for _, r := range c.ByOwner[name] {
		if r.Type == t {
			return true
		}
	}
	return false
}
