// Package verify checks RRSIG signature validity windows and tracks clock
// skew between the operator's reference clock and the responder.
package verify

import (
	"fmt"
	"time"

	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

// CheckWindow decides whether a signature is valid at time now, given an
// allowed skew tolerance in seconds. A signature is valid when
//
//	inception - skew <= now <= expiration + skew.
//
// Outside that window it is expired (now past expiration) or not-yet-valid
// (now before inception).
func CheckWindow(s model.DNSRecord, now int64, skew int64) model.SignatureCheck {
	c := model.SignatureCheck{
		Signer:      s.Signer,
		CoveredType: CoverType(s),
		Inception:   s.Inception,
		Expiration:  s.Expiration,
		Now:         now,
	}
	switch {
	case s.Expiration == 0 && s.Inception == 0:
		c.Valid = false
		c.Reason = "signature carries no validity window"
		return c
	case now < s.Inception-skew:
		c.Valid = false
		c.Reason = fmt.Sprintf("not yet valid: now %d < inception %d - skew %d", now, s.Inception, skew)
	case now > s.Expiration+skew:
		c.Valid = false
		c.Reason = fmt.Sprintf("expired: now %d > expiration %d + skew %d", now, s.Expiration, skew)
	default:
		c.Valid = true
		c.Reason = "inside validity window"
	}
	return c
}

// CoveredRecords returns the stored records that a given RRSIG claims to
// cover: the RRSIG's owner name and the type covered by its rdata header.
func CoveredRecords(cls *capture.Classify, sig model.DNSRecord) []model.DNSRecord {
	covered := CoverType(sig)
	if covered == "" {
		return nil
	}
	var out []model.DNSRecord
	for _, r := range cls.ByOwner[sig.Name] {
		if r.Type == model.TypeRRSIG {
			continue
		}
		if string(r.Type) == covered {
			out = append(out, r)
		}
	}
	return out
}

// CoverType extracts the covered type from an RRSIG record's rdata.
func CoverType(sig model.DNSRecord) string {
	fields := splitRData(sig.RData)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// splitRData splits rdata on whitespace.
func splitRData(rdata string) []string {
	var out []string
	cur := ""
	for _, r := range rdata {
		if r == ' ' || r == '\t' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// VerifySet runs CheckWindow over every RRSIG in the classification and
// returns the per-signature outcomes, skipping signatures whose owner has no
// covered records.
func VerifySet(cls *capture.Classify, now int64, skew int64) []model.SignatureCheck {
	var out []model.SignatureCheck
	for _, sig := range cls.RRSIGs {
		if len(CoveredRecords(cls, sig)) == 0 {
			continue
		}
		check := CheckWindow(sig, now, skew)
		if check.Valid {
			out = append(out, check)
		}
	}
	return out
}

// NowSeconds is the reference clock; kept as a variable so tests can pin it.
var NowSeconds = func() int64 { return time.Now().Unix() }
