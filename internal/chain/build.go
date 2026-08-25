// Package chain assembles the complete negative-proof evidence path for a
// capture and adjudicates whether the NXDOMAIN/NODATA answer is trustworthy.
package chain

import (
	"time"

	"task235-dnssecproof/internal/anchor"
	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/coverage"
	"task235-dnssecproof/internal/model"
	"task235-dnssecproof/internal/verify"
)

// ProofBuilder carries the inputs needed to construct a ChainProof.
type ProofBuilder struct {
	Trust    *anchor.Trust
	Classify *capture.Classify
	Now      int64
	Skew     int64
}

// Build assembles the delegation links, signature checks and coverage checks
// for the queried name of a capture. It never fails on a broken proof; it
// returns the evidence and lets Adjudicate decide the verdict.
func Build(pb ProofBuilder, queryName string) (model.ChainProof, error) {
	links, err := anchor.RebuildChain(pb.Trust, pb.Classify, queryName)
	if err != nil {
		return model.ChainProof{}, err
	}

	proof := model.ChainProof{
		CaptureID:  pb.Classify.CaptureID(),
		ChainState: model.ChainCandidate,
		Links:      links,
		Signatures: verify.VerifySet(pb.Classify, pb.Now, pb.Skew),
		CheckedAt:  nowTime(pb.Now),
	}

	// Coverage: NSEC first, then NSEC3, then wildcard/ENT special cases.
	intervals := coverage.NewNSECIntervals(pb.Classify.NSECs)
	n3Intervals := coverage.NewNSEC3Intervals(pb.Classify.NSEC3s)
	filteredN3 := n3Intervals[:0]
	for _, interval := range n3Intervals {
		if interval.Iterations == 0 {
			filteredN3 = append(filteredN3, interval)
		}
	}
	if iv, ok := coverage.CoverNSEC(intervals, queryName); ok {
		proof.Coverage = append(proof.Coverage, model.CoverageCheck{
			QueriedName: queryName,
			Owner:       iv.Owner,
			Next:        iv.Next,
			Covered:     true,
			Via:         "nsec",
			Detail:      coverage.DescribeNSEC(iv, queryName),
		})
	} else if n3iv, ok := coverage.CoverNSEC3(filteredN3, queryName); ok {
		proof.Coverage = append(proof.Coverage, model.CoverageCheck{
			QueriedName: queryName,
			Owner:       n3iv.OwnerHash,
			Next:        n3iv.NextHash,
			Covered:     true,
			Via:         "nsec3",
			Detail:      coverage.DescribeNSEC3(n3iv, queryName),
		})
	} else {
		// No direct interval coverage: try empty non-terminal and wildcard
		// cases, which are legitimate for NODATA and wildcard-synthesized
		// answers.
		ent := coverage.CheckEmptyNonTerminal(intervals, queryName)
		if ent.Proven {
			proof.Coverage = append(proof.Coverage, model.CoverageCheck{
				QueriedName: queryName,
				Owner:       ent.Name,
				Next:        ent.Name,
				Covered:     true,
				Via:         "ent",
				Detail:      ent.Detail,
			})
		} else {
			proof.Coverage = append(proof.Coverage, model.CoverageCheck{
				QueriedName: queryName,
				Covered:     false,
				Via:         "none",
				Detail:      "no NSEC/NSEC3/ENT interval covers the queried name",
			})
		}
	}
	return proof, nil
}

func nowTime(unix int64) time.Time {
	return time.Unix(unix, 0).UTC()
}
