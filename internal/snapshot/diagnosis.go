package snapshot

import (
	"strings"

	"task235-dnssecproof/internal/model"
)

// Diagnosis is a compact human-readable record attached to a capture after
// verification, summarizing the evidence surfaced during adjudication.
type Diagnosis struct {
	CaptureID   int64                 `json:"capture_id"`
	ChainState  model.ChainState      `json:"chain_state"`
	Verdict     string                `json:"verdict"`
	Missing     []string              `json:"missing"`
	Conflicts   []string              `json:"conflicts"`
	Expired     []string              `json:"expired"`
	SkewHint    string                `json:"skew_hint,omitempty"`
	CoverageVia string                `json:"coverage_via"` // "nsec" | "nsec3" | "ent" | "none"
}

// ComposeDiagnosis flattens a ChainProof into the Diagnosis view.
func ComposeDiagnosis(p model.ChainProof) Diagnosis {
	d := Diagnosis{
		CaptureID:  p.CaptureID,
		ChainState: p.ChainState,
		Verdict:    p.Verdict,
	}
	for _, m := range p.Missing {
		d.Missing = append(d.Missing, m)
	}
	for _, c := range p.Conflicts {
		d.Conflicts = append(d.Conflicts, c)
	}
	for _, s := range p.Signatures {
		if !s.Valid && strings.Contains(s.Reason, "expired") {
			d.Expired = append(d.Expired, s.Signer+" ("+s.Reason+")")
		}
	}
	for _, c := range p.Coverage {
		if c.Covered {
			d.CoverageVia = c.Via
			break
		}
	}
	if d.CoverageVia == "" {
		d.CoverageVia = "none"
	}
	return d
}
