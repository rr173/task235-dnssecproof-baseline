package verify

import (
	"fmt"
	"math"
)

// ClockDelta models the difference between the responder's signing clock and
// the operator's reference clock. A positive delta means the responder's
// signatures carry timestamps ahead of the reference clock.
type ClockDelta struct {
	MeasuredSeconds int64  `json:"measured_seconds"`
	Tolerance       int64  `json:"tolerance_seconds"`
	Skewed          bool   `json:"skewed"`
	Direction       string `json:"direction"` // "ahead" | "behind" | "none"
}

// InferSkew estimates responder clock skew from an expired signature: the
// amount by which the signature would have to be shifted to fall inside the
// validity window at time now.
func InferSkew(sigInception, sigExpiration, now int64) ClockDelta {
	delta := int64(0)
	switch {
	case now > sigExpiration:
		delta = now - sigExpiration
	case now < sigInception:
		delta = sigInception - now
	}
	skewed := math.Abs(float64(delta)) > 60
	dir := "none"
	switch {
	case delta > 0:
		dir = "ahead"
	case delta < 0:
		dir = "behind"
	}
	return ClockDelta{MeasuredSeconds: delta, Tolerance: 60, Skewed: skewed, Direction: dir}
}

// Adjust applies the inferred skew to a signature window and re-checks it.
// Used to answer "would this signature validate if the responder clock were
// corrected by the measured delta?".
func Adjust(sigInception, sigExpiration, now int64) (adjustedInception, adjustedExpiration int64, valid bool) {
	d := InferSkew(sigInception, sigExpiration, now)
	ai, ae := sigInception+d.MeasuredSeconds, sigExpiration+d.MeasuredSeconds
	return ai, ae, ai <= now && now <= ae
}

// Describe renders a human-readable explanation for a skew inference.
func Describe(d ClockDelta) string {
	switch d.Direction {
	case "ahead":
		return fmt.Sprintf("responder clock is ~%d s ahead of reference; signatures appear future-dated", d.MeasuredSeconds)
	case "behind":
		return fmt.Sprintf("responder clock is ~%d s behind reference; signatures appear already-expired", -d.MeasuredSeconds)
	default:
		return "no meaningful clock skew inferred"
	}
}
