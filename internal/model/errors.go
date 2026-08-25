// Package model defines the core entities, state machines and domain errors
// of the DNSSEC negative-answer proof-chain diagnosis service.
package model

import "errors"

// Domain errors returned by business packages. The HTTP layer maps them to
// 4xx responses via StatusForError.
var (
	ErrNotFound       = errors.New("not found")
	ErrConflict       = errors.New("state conflict")
	ErrInvalidName    = errors.New("invalid domain name encoding")
	ErrBadSignature   = errors.New("record signature mismatch")
	ErrDelegationLoop = errors.New("delegation loop detected")
	ErrSealed         = errors.New("batch is sealed and immutable")
	ErrCoverageGap    = errors.New("no covering NSEC/NSEC3 record")
	ErrSignatureGap   = errors.New("signature outside validity window")
	ErrEmptyCapture   = errors.New("capture has no query records")
)

// StatusForError maps a domain error to an HTTP status code.
func StatusForError(err error) int {
	switch {
	case errors.Is(err, ErrNotFound):
		return 404
	case errors.Is(err, ErrConflict), errors.Is(err, ErrSealed):
		return 409
	case errors.Is(err, ErrInvalidName), errors.Is(err, ErrBadSignature),
		errors.Is(err, ErrDelegationLoop), errors.Is(err, ErrEmptyCapture):
		return 400
	default:
		return 500
	}
}
