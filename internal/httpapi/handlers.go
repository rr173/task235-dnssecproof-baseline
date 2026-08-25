package httpapi

import (
	"task235-dnssecproof/internal/capture"
	"task235-dnssecproof/internal/model"
)

// ingestRequest is the JSON body of POST /api/captures.
type ingestRequest struct {
	Label     string   `json:"label"`
	Source    string   `json:"source"`
	QueryLine string   `json:"query_line"`
	Records   []string `json:"records"`
}

func (in ingestRequest) toBatch() capture.IngestBatch {
	return capture.IngestBatch{
		Label:     in.Label,
		Source:    in.Source,
		QueryLine: in.QueryLine,
		Records:   in.Records,
	}
}

// recordAppendRequest is the JSON body of POST /api/captures/{id}/records.
type recordAppendRequest struct {
	Records []string `json:"records"`
}

// anchorRequest is the JSON body of POST /api/captures/{id}/anchors.
type anchorRequest struct {
	Zone      string `json:"zone"`
	KeyTag    uint16 `json:"key_tag"`
	Algorithm uint8  `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

func (in anchorRequest) toAnchor() model.TrustAnchor {
	return model.TrustAnchor{
		Zone:      in.Zone,
		KeyTag:    in.KeyTag,
		Algorithm: in.Algorithm,
		PublicKey: in.PublicKey,
	}
}
