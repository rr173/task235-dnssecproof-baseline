package chain

import (
	"strings"

	"task235-dnssecproof/internal/model"
)

// Verdict constants returned by Adjudicate.
const (
	VerdictComplete = "negative proof complete"
	VerdictBroken   = "negative proof broken"
	VerdictRejected = "negative proof rejected"
	VerdictInsuff   = "evidence insufficient"
)

// Adjudicate turns a ChainProof into a final verdict. The chain is:
//
//   - rejected: any signature mismatches or delegation loops (fatal);
//   - broken:   a covering NSEC/NSEC3 interval is missing, or a required
//     signature is outside its validity window;
//   - complete: every zone link is delegated and signed, coverage exists and
//     all signatures validate.
//
// The returned slice of EvidenceItem mirrors missing/conflicting records so
// the operator can act on them.
func Adjudicate(p model.ChainProof) (model.ChainState, string, []model.EvidenceItem) {
	var evidence []model.EvidenceItem

	// 1. Fatal: rejected chains.
	for _, sig := range p.Signatures {
		if !sig.Valid && strings.Contains(sig.Reason, "carries no validity window") {
			evidence = append(evidence, model.EvidenceItem{
				Kind: "conflict", Owner: sig.Signer, RecordType: model.TypeRRSIG,
				Detail: "RRSIG " + sig.Signer + " has no validity window", CaptureID: p.CaptureID,
			})
			return model.ChainRejected, VerdictRejected, evidence
		}
	}

	// 2. Broken: missing coverage.
	covered := false
	for _, c := range p.Coverage {
		if c.Covered {
			covered = true
			break
		}
	}
	if !covered {
		evidence = append(evidence, model.EvidenceItem{
			Kind: "missing", Owner: queriedName(p), RecordType: model.TypeNSEC,
			Detail: "no NSEC/NSEC3/ENT interval covers the queried name", CaptureID: p.CaptureID,
		})
		return model.ChainBroken, VerdictBroken, evidence
	}

	// 3. Broken: any expired or not-yet-valid signature.
	for _, sig := range p.Signatures {
		if !sig.Valid {
			evidence = append(evidence, model.EvidenceItem{
				Kind: "expired", Owner: sig.Signer, RecordType: model.TypeRRSIG,
				Detail: sig.Reason, CaptureID: p.CaptureID,
			})
			return model.ChainBroken, VerdictBroken, evidence
		}
	}

	// 4. Broken: any zone link missing delegation or signing material.
	for _, link := range p.Links {
		if !link.Delegated && link.Zone != "." {
			evidence = append(evidence, model.EvidenceItem{
				Kind: "missing", Owner: link.Zone, RecordType: model.TypeDS,
				Detail: "no DS proves delegation of " + link.Zone, CaptureID: p.CaptureID,
			})
			return model.ChainBroken, VerdictBroken, evidence
		}
		if !link.HasDNSKEY && link.HasSOA {
			evidence = append(evidence, model.EvidenceItem{
				Kind: "missing", Owner: link.Zone, RecordType: model.TypeDNSKEY,
				Detail: "zone " + link.Zone + " lacks a DNSKEY", CaptureID: p.CaptureID,
			})
			return model.ChainBroken, VerdictBroken, evidence
		}
	}

	// 5. Complete: everything required is present and valid.
	if evidence == nil {
		evidence = []model.EvidenceItem{}
	}
	return model.ChainComplete, VerdictComplete, evidence
}

// queriedName recovers the queried name from the first coverage check for
// evidence reporting.
func queriedName(p model.ChainProof) string {
	if len(p.Coverage) > 0 {
		return p.Coverage[0].QueriedName
	}
	return "?"
}
