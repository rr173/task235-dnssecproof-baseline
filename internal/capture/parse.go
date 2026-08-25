// Package capture parses and normalizes DNS queries and resource records
// from packet captures, validating domain-name encodings and extracting the
// fields that matter for negative proofs (NSEC next names, NSEC3 hashes,
// RRSIG validity windows).
package capture

import (
	"fmt"
	"strings"

	"task235-dnssecproof/internal/model"
)

// CanonicalName lowercases a domain name, trims the trailing dot, and
// collapses a bare "." to the empty root label. All stored names use the
// canonical form so interval comparisons in canonical order space are sound.
func CanonicalName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".")
	if n == "" {
		return "."
	}
	return n
}

// ValidateName checks the label encoding rules of RFC 1035: total wire
// length at most 255 octets, every label between 1 and 63 octets, and no
// embedded whitespace or dots inside labels.
func ValidateName(name string) error {
	canon := CanonicalName(name)
	if canon == "." {
		return nil
	}
	if len(canon) > 255 {
		return fmt.Errorf("%w: name longer than 255 octets", model.ErrInvalidName)
	}
	for _, label := range strings.Split(canon, ".") {
		if label == "" {
			return fmt.Errorf("%w: empty label in %q", model.ErrInvalidName, name)
		}
		if len(label) > 63 {
			return fmt.Errorf("%w: label longer than 63 octets in %q", model.ErrInvalidName, name)
		}
		for _, r := range label {
			if r == ' ' || r == '\t' || r == '.' {
				return fmt.Errorf("%w: illegal character in label %q", model.ErrInvalidName, label)
			}
		}
	}
	return nil
}

// Parent returns the immediate parent zone of a canonical name. The root's
// parent is the root itself; "www.example.com" -> "example.com".
func Parent(name string) string {
	canon := CanonicalName(name)
	if canon == "." {
		return "."
	}
	idx := strings.Index(canon, ".")
	if idx < 0 {
		return "."
	}
	return canon[idx+1:]
}

// ZoneOf returns the zone that owns a name: the closest enclosing name that
// carries an SOA or is a trust anchor.
func ZoneOf(name string, zones []string) string {
	canon := CanonicalName(name)
	best := "."
	for _, z := range zones {
		cz := CanonicalName(z)
		if cz == "." {
			continue
		}
		if isSubdomainOf(canon, cz) && len(cz) > len(best) {
			best = cz
		}
	}
	return best
}

// isSubdomainOf reports whether child equals parent or is a strict
// subdomain of it in the canonical label tree.
func isSubdomainOf(child, parent string) bool {
	if child == parent {
		return true
	}
	if parent == "." {
		return true
	}
	return strings.HasSuffix(child, "."+parent)
}

// ParseQueryName extracts the queried name from a minimal textual query
// header, e.g. "example.com. IN A" or "nxdomain.example.com. AAAA".
func ParseQueryName(line string) (string, string, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", "", fmt.Errorf("malformed query line %q", line)
	}
	name := fields[0]
	qtype := strings.ToUpper(fields[len(fields)-1])
	if err := ValidateName(name); err != nil {
		return "", "", err
	}
	return CanonicalName(name), qtype, nil
}

// ParseRecord parses a textual resource record line of the form
//
//	<owner> <ttl> <class> <type> <rdata...>
//
// and returns a normalized DNSRecord. RRSIG rdata carries signer, inception
// and expiration which are extracted eagerly; NSEC/NSEC3 next/hash fields are
// kept in RData for the coverage package.
func ParseRecord(line string) (model.DNSRecord, error) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return model.DNSRecord{}, fmt.Errorf("malformed record line %q", line)
	}
	owner := CanonicalName(fields[0])
	if err := ValidateName(owner); err != nil {
		return model.DNSRecord{}, err
	}
	var ttl uint32
	if _, err := fmt.Sscanf(fields[1], "%d", &ttl); err != nil {
		return model.DNSRecord{}, fmt.Errorf("bad TTL in %q", line)
	}
	rec := model.DNSRecord{
		Name:  owner,
		Type:  model.RRType(strings.ToUpper(fields[3])),
		TTL:   ttl,
		RData: strings.Join(fields[4:], " "),
		State: model.RecordRaw,
	}
	switch rec.Type {
	case model.TypeRRSIG:
		if err := fillRRSIG(&rec, fields[4:]); err != nil {
			return model.DNSRecord{}, err
		}
	case model.TypeNSEC3:
		// NSEC3 rdata: hash-alg flags iterations salt next-hash ...
		if len(fields) < 9 {
			return model.DNSRecord{}, fmt.Errorf("short NSEC3 rdata in %q", line)
		}
	case model.TypeNSEC:
		if len(fields) < 6 {
			return model.DNSRecord{}, fmt.Errorf("short NSEC rdata in %q", line)
		}
	}
	return rec, nil
}

// fillRRSIG extracts signer, inception and expiration from RRSIG rdata:
//
//	<type-covered> <algorithm> <labels> <orig-ttl> <expiration> <inception>
//	<key-tag> <signer-name> <signature...>
//
// Expiration and inception are unix timestamps in seconds.
func fillRRSIG(rec *model.DNSRecord, rd []string) error {
	if len(rd) < 8 {
		return fmt.Errorf("short RRSIG rdata")
	}
	var exp, inc int64
	if _, err := fmt.Sscanf(rd[4], "%d", &exp); err != nil {
		return fmt.Errorf("bad RRSIG expiration %q", rd[4])
	}
	if _, err := fmt.Sscanf(rd[5], "%d", &inc); err != nil {
		return fmt.Errorf("bad RRSIG inception %q", rd[5])
	}
	signer := CanonicalName(rd[7])
	if err := ValidateName(signer); err != nil {
		return err
	}
	rec.Signer = signer
	rec.Inception = inc
	rec.Expiration = exp
	return nil
}
