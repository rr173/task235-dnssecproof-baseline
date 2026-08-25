package model

import "time"

// BatchState is the lifecycle of a diagnosis batch: it is created while
// packet captures are still being written, moves into verification, ends
// either insufficient or confirmed, and may be sealed to freeze the
// evidence baseline.
type BatchState string

const (
	BatchReceiving   BatchState = "receiving"
	BatchVerifying   BatchState = "verifying"
	BatchInsufficient BatchState = "insufficient"
	BatchConfirmed   BatchState = "confirmed"
	BatchSealed      BatchState = "sealed"
)

// RecordState tracks the per-record verification outcome.
type RecordState string

const (
	RecordRaw      RecordState = "raw"
	RecordVerified RecordState = "verified"
	RecordExpired  RecordState = "expired"
	RecordConflict RecordState = "conflict"
	RecordMissing  RecordState = "missing"
)

// ChainState tracks the reconstructed delegation/negative proof chain.
type ChainState string

const (
	ChainCandidate ChainState = "candidate"
	ChainComplete  ChainState = "complete"
	ChainBroken    ChainState = "broken"
	ChainRejected  ChainState = "rejected"
)

// SnapshotState tracks a published diagnosis snapshot.
type SnapshotState string

const (
	SnapshotDraft      SnapshotState = "draft"
	SnapshotPublished  SnapshotState = "published"
	SnapshotSuperseded SnapshotState = "superseded"
)

// RRType is a DNS resource record type relevant to negative proofs.
type RRType string

const (
	TypeNS     RRType = "NS"
	TypeDS     RRType = "DS"
	TypeRRSIG  RRType = "RRSIG"
	TypeNSEC   RRType = "NSEC"
	TypeNSEC3  RRType = "NSEC3"
	TypeSOA    RRType = "SOA"
	TypeDNSKEY RRType = "DNSKEY"
	TypeA      RRType = "A"
	TypeAAAA   RRType = "AAAA"
)

// Capture is a received packet capture: the DNS query plus the record set
// that the resolver returned together with the negative answer.
type Capture struct {
	ID          int64     `json:"id"`
	Label       string    `json:"label"`
	Source      string    `json:"source"`
	QueryName   string    `json:"query_name"`   // canonical (lowercase, no trailing dot)
	QueryType   string    `json:"query_type"`   // e.g. A, AAAA, TXT
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	State       BatchState `json:"state"`
	ClockSkew   int64     `json:"clock_skew_seconds"` // positive = responder clock ahead
	Fingerprint string    `json:"fingerprint"`        // sha256 of query+records for idempotency
}

// DNSRecord is a single resource record stored on a capture.
type DNSRecord struct {
	ID         int64      `json:"id"`
	CaptureID  int64      `json:"capture_id"`
	Name       string     `json:"name"`   // owner name, canonical
	Type       RRType     `json:"type"`
	TTL        uint32     `json:"ttl"`
	RData      string     `json:"rdata"` // canonical textual rdata
	Signer     string     `json:"signer,omitempty"`
	Inception  int64      `json:"inception,omitempty"`  // unix seconds
	Expiration int64      `json:"expiration,omitempty"` // unix seconds
	State      RecordState `json:"state"`
}

// TrustAnchor is a DNSKEY (or DS) trusted by the operator and used as the
// root of the delegation chain reconstruction.
type TrustAnchor struct {
	ID        int64     `json:"id"`
	CaptureID int64     `json:"capture_id"`
	Zone      string    `json:"zone"`
	KeyTag    uint16    `json:"key_tag"`
	Algorithm uint8     `json:"algorithm"`
	PublicKey string    `json:"public_key"`
	Active    bool      `json:"active"`
	AddedAt   time.Time `json:"added_at"`
}

// ChainLink is one step of the reconstructed delegation path from the trust
// anchor down to the zone that should have produced the negative answer.
type ChainLink struct {
	Zone       string     `json:"zone"`
	Delegated  bool       `json:"delegated"`  // DS exists at parent
	HasDNSKEY  bool       `json:"has_dnskey"`
	HasSOA     bool       `json:"has_soa"`
	HasNSEC    bool       `json:"has_nsec"`
	HasNSEC3   bool       `json:"has_nsec3"`
	State      ChainState `json:"state"`
	Issues     []string   `json:"issues,omitempty"`
}

// SignatureCheck is the outcome of verifying one RRSIG against its record set.
type SignatureCheck struct {
	Signer      string `json:"signer"`
	CoveredType string `json:"covered_type"`
	Inception   int64  `json:"inception"`
	Expiration  int64  `json:"expiration"`
	Now         int64  `json:"now"`
	Valid       bool   `json:"valid"`
	Reason      string `json:"reason"`
}

// CoverageCheck is the outcome of checking whether a NSEC/NSEC3 record covers
// the queried name in canonical order space.
type CoverageCheck struct {
	QueriedName string `json:"queried_name"`
	Owner       string `json:"owner"`
	Next        string `json:"next"`
	Covered     bool   `json:"covered"`
	Via         string `json:"via"` // "nsec" | "nsec3" | "wildcard" | "none"
	Detail      string `json:"detail,omitempty"`
}

// ChainProof is the full evidence path produced for a capture: chain links,
// signature checks and coverage checks, plus the final verdict.
type ChainProof struct {
	CaptureID   int64            `json:"capture_id"`
	ChainState  ChainState       `json:"chain_state"`
	Links       []ChainLink      `json:"links"`
	Signatures  []SignatureCheck `json:"signatures"`
	Coverage    []CoverageCheck  `json:"coverage"`
	Verdict     string           `json:"verdict"`
	Missing     []string         `json:"missing,omitempty"`
	Conflicts   []string         `json:"conflicts,omitempty"`
	CheckedAt   time.Time        `json:"checked_at"`
}

// DiagnosisSnapshot is an immutable published conclusion for a capture.
type DiagnosisSnapshot struct {
	ID             int64         `json:"id"`
	CaptureID      int64         `json:"capture_id"`
	State          SnapshotState `json:"state"`
	Title          string        `json:"title"`
	Verdict        string        `json:"verdict"`
	ChainState     ChainState    `json:"chain_state"`
	SkewBasis      int64         `json:"skew_basis_seconds"`
	PublishedAt    time.Time     `json:"published_at"`
	SupersededAt   *time.Time    `json:"superseded_at,omitempty"`
	EvidenceDigest string        `json:"evidence_digest"` // sha256 of the proof payload
}

// EvidenceItem is a missing/conflicting record surfaced during verification.
type EvidenceItem struct {
	Kind       string      `json:"kind"` // "missing" | "conflict" | "expired"
	Owner      string      `json:"owner"`
	RecordType RRType      `json:"record_type"`
	Detail     string      `json:"detail"`
	Resolved   bool        `json:"resolved"`
	CaptureID  int64       `json:"capture_id"`
}
