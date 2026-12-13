package server

import (
	"errors"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// Finding verification endpoints (proof of exploitation): an operator (or
// the verifying agent on their behalf) records the verification status,
// POE level, confidence + rationale, counter-evidence and retest linkage;
// every assessment is kept in the append-only history. Both routes sit
// behind requireAuth like the rest of the findings API; the actor is the
// token subject, so assessments are attributable per account.

// verificationActor resolves the caller's username for the audit trail.
func (s *Server) verificationActor(r *http.Request) string {
	if claims, err := parseJWT(extractToken(r), s.jwtKey); err == nil && claims.Subject != "" {
		return claims.Subject
	}
	return "operator"
}

// POST /api/exploration/findings/{id}/verification
// Body: {verification_status, poe_level, confidence_level,
// confidence_rationale, counter_evidence, retest_finding_id}.
func (s *Server) setFindingVerification(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var upd db.VerificationUpdate
	if err := decode(r, &upd); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := upd.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	found, err := pg.SetFindingVerification(id, &upd, s.verificationActor(r))
	if err != nil {
		if errors.Is(err, db.ErrInvalidVerification) {
			writeErr(w, 400, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if !found {
		writeErr(w, 404, "finding not found")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "finding": findingFromDB(f, nil)})
}

// GET /api/exploration/findings/{id}/verifications — assessment history, newest first.
func (s *Server) listFindingVerifications(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	history, err := pg.ListFindingVerifications(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"verifications": history})
}
