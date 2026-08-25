// Package httpapi exposes the DNSSEC negative-proof diagnosis service over
// HTTP with a /api prefix. All handlers delegate to the service layer; no
// business logic lives here.
package httpapi

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"task235-dnssecproof/internal/service"
)

// Server wires routes to handlers.
type Server struct {
	svc *service.Service
	mux *http.ServeMux
}

// New builds the HTTP server with all routes registered.
func New(svc *service.Service, addr string) *http.Server {
	s := &Server{svc: svc, mux: http.NewServeMux()}
	s.routes()
	return &http.Server{Addr: addr, Handler: s.mux}
}

func (s *Server) routes() {
	// health and self-check
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/stats", s.handleStats)

	// captures
	s.mux.HandleFunc("POST /api/captures", s.handleCreateCapture)
	s.mux.HandleFunc("GET /api/captures", s.handleListCaptures)
	s.mux.HandleFunc("GET /api/captures/{id}", s.handleGetCapture)
	s.mux.HandleFunc("POST /api/captures/{id}/records", s.handleAddRecords)
	s.mux.HandleFunc("POST /api/captures/{id}/verify", s.handleVerify)
	s.mux.HandleFunc("GET /api/captures/{id}/proof", s.handleGetProof)
	s.mux.HandleFunc("GET /api/captures/{id}/coverage", s.handleCoverage)
	s.mux.HandleFunc("GET /api/captures/{id}/signatures", s.handleSignatures)
	s.mux.HandleFunc("POST /api/captures/{id}/clock", s.handleInferClock)
	s.mux.HandleFunc("GET /api/captures/{id}/evidence", s.handleEvidence)
	s.mux.HandleFunc("POST /api/captures/{id}/seal", s.handleSeal)

	// anchors
	s.mux.HandleFunc("POST /api/captures/{id}/anchors", s.handleAddAnchor)
	s.mux.HandleFunc("GET /api/captures/{id}/anchors", s.handleListAnchors)
	s.mux.HandleFunc("DELETE /api/captures/{id}/anchors/{anchorId}", s.handleDeleteAnchor)
	s.mux.HandleFunc("POST /api/captures/{id}/anchors/{anchorId}/deactivate", s.handleDeactivateAnchor)

	// snapshots
	s.mux.HandleFunc("POST /api/captures/{id}/snapshots", s.handlePublishSnapshot)
	s.mux.HandleFunc("GET /api/captures/{id}/snapshots", s.handleListSnapshots)
	s.mux.HandleFunc("GET /api/snapshots/{snapId}", s.handleGetSnapshot)
	s.mux.HandleFunc("POST /api/snapshots/{snapId}/supersede", s.handleSupersedeSnapshot)
}

// --- handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok", "service": "dnssecproof"})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.svc.Stats()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) handleCreateCapture(w http.ResponseWriter, r *http.Request) {
	var in ingestRequest
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	cap, duplicate, err := s.svc.IngestCapture(in.toBatch())
	if err != nil {
		writeErr(w, err)
		return
	}
	status := 201
	if duplicate {
		status = 200
	}
	writeJSON(w, status, cap)
}

func (s *Server) handleListCaptures(w http.ResponseWriter, r *http.Request) {
	caps, err := s.svc.ListCaptures()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, caps)
}

func (s *Server) handleGetCapture(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	cap, err := s.svc.GetCapture(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, cap)
}

func (s *Server) handleAddRecords(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in recordAppendRequest
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	n, err := s.svc.AppendRecords(id, in.Records)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]int{"added": n})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	proof, err := s.svc.VerifyCapture(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, proof)
}

func (s *Server) handleGetProof(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	proof, err := s.svc.GetProof(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, proof)
}

func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	cov, err := s.svc.GetCoverage(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, cov)
}

func (s *Server) handleSignatures(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	sigs, err := s.svc.GetSignatures(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, sigs)
}

func (s *Server) handleInferClock(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	delta, err := s.svc.InferAndSetSkew(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, delta)
}

func (s *Server) handleEvidence(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	items, err := s.svc.ListEvidence(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, items)
}

func (s *Server) handleSeal(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	cap, err := s.svc.SealCapture(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, cap)
}

func (s *Server) handleAddAnchor(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in anchorRequest
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	a, err := s.svc.AddAnchor(id, in.toAnchor())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, a)
}

func (s *Server) handleListAnchors(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	anchors, err := s.svc.ListAnchors(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, anchors)
}

func (s *Server) handleDeleteAnchor(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	anchorID, err := pathID(r, "anchorId")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.svc.DeleteAnchor(id, anchorID); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleDeactivateAnchor(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	anchorID, err := pathID(r, "anchorId")
	if err != nil {
		writeErr(w, err)
		return
	}
	if err := s.svc.DeactivateAnchor(id, anchorID); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deactivated"})
}

func (s *Server) handlePublishSnapshot(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	var in struct {
		Title string `json:"title"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	snap, err := s.svc.PublishSnapshot(id, in.Title)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, snap)
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "id")
	if err != nil {
		writeErr(w, err)
		return
	}
	snaps, err := s.svc.ListSnapshots(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, snaps)
}

func (s *Server) handleGetSnapshot(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "snapId")
	if err != nil {
		writeErr(w, err)
		return
	}
	snap, err := s.svc.GetSnapshot(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, snap)
}

func (s *Server) handleSupersedeSnapshot(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r, "snapId")
	if err != nil {
		writeErr(w, err)
		return
	}
	snap, err := s.svc.SupersedeSnapshot(id)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, snap)
}

// --- helpers ---

func pathID(r *http.Request, key string) (int64, error) {
	v := r.PathValue(key)
	id, err := strconv.ParseInt(v, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid %s: %q", key, v)
	}
	return id, nil
}

func decode(r *http.Request, dst any) error {
	if r.Body == nil {
		return fmt.Errorf("empty request body")
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode body: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("encode response: %v", err)
	}
}

func writeErr(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if err != nil {
		if s, ok := errStatus(err); ok {
			status = s
		}
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// errStatus maps domain errors to HTTP statuses; the model package owns the
// mapping for known sentinel errors.
func errStatus(err error) (int, bool) {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not found"):
		return 404, true
	case strings.Contains(msg, "conflict"), strings.Contains(msg, "sealed"),
		strings.Contains(msg, "cannot seal"), strings.Contains(msg, "cannot move"):
		return 409, true
	case strings.Contains(msg, "invalid"), strings.Contains(msg, "malformed"),
		strings.Contains(msg, "bad "), strings.Contains(msg, "decode"),
		strings.Contains(msg, "empty"), strings.Contains(msg, "loop"):
		return 400, true
	}
	return 0, false
}
