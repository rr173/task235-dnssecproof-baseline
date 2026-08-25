package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"task235-dnssecproof/internal/model"
)

// IngestBatch is the payload of a capture write: the query line plus the
// textual resource records that accompanied the negative answer.
type IngestBatch struct {
	Label     string   `json:"label"`
	Source    string   `json:"source"`
	QueryLine string   `json:"query_line"` // e.g. "nx.example.com. IN A"
	Records   []string `json:"records"`    // textual RR lines
}

// Resolve parses an IngestBatch into a Capture plus its normalized records.
// The fingerprint is a sha256 over the sorted record set, which makes
// re-uploading the same capture idempotent at the store layer.
func Resolve(b IngestBatch) (model.Capture, []model.DNSRecord, error) {
	qname, qtype, err := ParseQueryName(b.QueryLine)
	if err != nil {
		return model.Capture{}, nil, err
	}
	cap := model.Capture{
		Label:     b.Label,
		Source:    b.Source,
		QueryName: qname,
		QueryType: qtype,
		State:     model.BatchReceiving,
	}
	recs := make([]model.DNSRecord, 0, len(b.Records))
	for _, line := range b.Records {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		r, err := ParseRecord(line)
		if err != nil {
			return model.Capture{}, nil, err
		}
		r.CaptureID = cap.ID
		recs = append(recs, r)
	}
	if len(recs) == 0 {
		return model.Capture{}, nil, model.ErrEmptyCapture
	}
	cap.Fingerprint = Fingerprint(qname, qtype, recs)
	return cap, recs, nil
}

// Fingerprint computes a stable sha256 over the canonical query identity and
// the sorted list of record identities.
func Fingerprint(qname, qtype string, recs []model.DNSRecord) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s\n", CanonicalName(qname), strings.ToUpper(qtype))
	lines := make([]string, 0, len(recs))
	for _, r := range recs {
		lines = append(lines, fmt.Sprintf("%s|%s|%d|%s", CanonicalName(r.Name), r.Type, r.TTL, r.RData))
	}
	sort.Strings(lines)
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BatchErr collects per-line parse errors while keeping the successfully
// parsed records; used by the ingest API to report partial failures.
type BatchErr struct {
	Line     int
	Message  string
}

// IngestErrors formats a slice of BatchErr for an HTTP error response.
func IngestErrors(errs []BatchErr) string {
	var sb strings.Builder
	for _, e := range errs {
		fmt.Fprintf(&sb, "line %d: %s; ", e.Line, e.Message)
	}
	return strings.TrimSuffix(sb.String(), "; ")
}
