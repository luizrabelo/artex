package db

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Verified findings (migration 0005): every finding carries a verification
// status and a proof-of-exploitation (POE) level alongside the free-form
// evidence, plus counter-evidence, a confidence rationale, and a link to
// the finding its retest produced. Each assessment is appended to
// finding_verifications so the current row is always explainable.

// Finding verification statuses (findings.verification_status).
const (
	VerificationUnverified   = "unverified"
	VerificationVerifying    = "verifying"
	VerificationVerified     = "verified"
	VerificationRefuted      = "refuted"
	VerificationInconclusive = "inconclusive"
)

// ValidVerificationStatus reports whether s is a known verification status.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationUnverified, VerificationVerifying, VerificationVerified,
		VerificationRefuted, VerificationInconclusive:
		return true
	}
	return false
}

// POE (proof-of-exploitation) levels (findings.poe_level). "" means the
// finding has never been assessed for proof.
const (
	POENone       = "none"       // assessed: no proof beyond the report itself
	POEObserved   = "observed"   // vulnerable behavior directly observed
	POEReproduced = "reproduced" // independently reproduced by the verifier
	POEExploited  = "exploited"  // end-to-end impact demonstrated
)

// ValidPOELevel reports whether s is a known POE level ("" allowed).
func ValidPOELevel(s string) bool {
	switch s {
	case "", POENone, POEObserved, POEReproduced, POEExploited:
		return true
	}
	return false
}

// POERank orders POE levels for comparisons ("" and none both rank 0).
func POERank(s string) int {
	switch s {
	case POEObserved:
		return 1
	case POEReproduced:
		return 2
	case POEExploited:
		return 3
	}
	return 0
}

// Confidence levels (findings.confidence_level); "" = unassessed.
const (
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

// ValidConfidenceLevel reports whether s is a known confidence level.
func ValidConfidenceLevel(s string) bool {
	switch s {
	case "", ConfidenceLow, ConfidenceMedium, ConfidenceHigh:
		return true
	}
	return false
}

// Caps for free-text verification fields (keeps rows and payloads bounded).
const (
	MaxConfidenceRationaleLen = 4000
	MaxCounterEvidenceLen     = 4000
)

// ErrInvalidVerification is wrapped by every validation failure in
// VerificationUpdate.Validate so API handlers can map them to 400.
var ErrInvalidVerification = errors.New("invalid verification")

// VerificationUpdate is one verification assessment of a finding. Empty
// string fields clear/leave-unset their columns (the whole verification
// record is replaced, and the previous state survives in history).
type VerificationUpdate struct {
	VerificationStatus  string `json:"verification_status"`
	POELevel            string `json:"poe_level"`
	ConfidenceLevel     string `json:"confidence_level"`
	ConfidenceRationale string `json:"confidence_rationale"`
	CounterEvidence     string `json:"counter_evidence"`
	RetestFindingID     *int64 `json:"retest_finding_id,omitempty"`
}

// Validate enforces the cross-field rules a bare enum check cannot:
//   - status/level values must be in their allowlists;
//   - "verified" requires an actual proof level above none (a finding
//     cannot be verified on the strength of its own report alone);
//   - "refuted" requires counter-evidence stating why;
//   - "verified"/"refuted" require a confidence rationale (the claim must
//     be explainable, mirroring the history record);
//   - text fields stay within caps.
func (u *VerificationUpdate) Validate() error {
	if !ValidVerificationStatus(u.VerificationStatus) {
		return fmt.Errorf("%w: bad verification_status %q", ErrInvalidVerification, u.VerificationStatus)
	}
	if !ValidPOELevel(u.POELevel) {
		return fmt.Errorf("%w: bad poe_level %q", ErrInvalidVerification, u.POELevel)
	}
	if !ValidConfidenceLevel(u.ConfidenceLevel) {
		return fmt.Errorf("%w: bad confidence_level %q", ErrInvalidVerification, u.ConfidenceLevel)
	}
	if len(u.ConfidenceRationale) > MaxConfidenceRationaleLen {
		return fmt.Errorf("%w: confidence_rationale exceeds %d chars", ErrInvalidVerification, MaxConfidenceRationaleLen)
	}
	if len(u.CounterEvidence) > MaxCounterEvidenceLen {
		return fmt.Errorf("%w: counter_evidence exceeds %d chars", ErrInvalidVerification, MaxCounterEvidenceLen)
	}
	switch u.VerificationStatus {
	case VerificationVerified:
		if POERank(u.POELevel) < 1 {
			return fmt.Errorf("%w: verified requires a poe_level of observed, reproduced or exploited", ErrInvalidVerification)
		}
		if strings.TrimSpace(u.ConfidenceRationale) == "" {
			return fmt.Errorf("%w: verified requires a confidence_rationale", ErrInvalidVerification)
		}
	case VerificationRefuted:
		if strings.TrimSpace(u.CounterEvidence) == "" {
			return fmt.Errorf("%w: refuted requires counter_evidence", ErrInvalidVerification)
		}
		if strings.TrimSpace(u.ConfidenceRationale) == "" {
			return fmt.Errorf("%w: refuted requires a confidence_rationale", ErrInvalidVerification)
		}
	}
	if u.RetestFindingID != nil && *u.RetestFindingID <= 0 {
		return fmt.Errorf("%w: retest_finding_id must be positive", ErrInvalidVerification)
	}
	return nil
}

// FindingVerification is one append-only assessment row.
type FindingVerification struct {
	ID                  int64     `json:"id"`
	FindingID           int64     `json:"finding_id"`
	VerificationStatus  string    `json:"verification_status"`
	POELevel            string    `json:"poe_level"`
	ConfidenceLevel     string    `json:"confidence_level"`
	ConfidenceRationale string    `json:"confidence_rationale"`
	CounterEvidence     string    `json:"counter_evidence"`
	RetestFindingID     *int64    `json:"retest_finding_id,omitempty"`
	Actor               string    `json:"actor"`
	CreatedAt           time.Time `json:"created_at"`
}

// SetFindingVerification replaces a finding's verification fields and
// appends the assessment to its history, atomically. found=false when the
// finding does not exist. verified_by/at are stamped from actor/now when
// the new status is a terminal verdict (verified/refuted); they are
// cleared when the finding goes back to unverified/verifying.
func (d *DB) SetFindingVerification(findingID int64, upd *VerificationUpdate, actor string) (found bool, err error) {
	if upd == nil {
		return false, fmt.Errorf("%w: nil update", ErrInvalidVerification)
	}
	if err := upd.Validate(); err != nil {
		return false, err
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck

	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1)`, findingID).Scan(&exists); err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	if upd.RetestFindingID != nil {
		var linked bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id = $1)`, *upd.RetestFindingID).Scan(&linked); err != nil {
			return false, err
		}
		if !linked {
			return false, fmt.Errorf("%w: retest_finding_id %d not found", ErrInvalidVerification, *upd.RetestFindingID)
		}
	}

	terminal := upd.VerificationStatus == VerificationVerified || upd.VerificationStatus == VerificationRefuted
	var verifiedBy any
	var verifiedAt any
	if terminal {
		verifiedBy = actor
		verifiedAt = time.Now()
	}
	if _, err := tx.Exec(
		`UPDATE findings SET
		   verification_status = $2, poe_level = $3, confidence_level = $4,
		   confidence_rationale = $5, counter_evidence = $6,
		   retest_finding_id = $7, verified_by = $8, verified_at = $9
		 WHERE id = $1`,
		findingID, upd.VerificationStatus, upd.POELevel, upd.ConfidenceLevel,
		upd.ConfidenceRationale, upd.CounterEvidence, upd.RetestFindingID,
		verifiedByOrEmpty(verifiedBy), verifiedAt); err != nil {
		return false, err
	}
	if _, err := tx.Exec(
		`INSERT INTO finding_verifications
		   (finding_id, verification_status, poe_level, confidence_level,
		    confidence_rationale, counter_evidence, retest_finding_id, actor)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		findingID, upd.VerificationStatus, upd.POELevel, upd.ConfidenceLevel,
		upd.ConfidenceRationale, upd.CounterEvidence, upd.RetestFindingID, actor); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func verifiedByOrEmpty(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// ListFindingVerifications returns a finding's assessment history,
// newest first.
func (d *DB) ListFindingVerifications(findingID int64) ([]*FindingVerification, error) {
	rows, err := d.Query(
		`SELECT id, finding_id, verification_status, poe_level, confidence_level,
		        confidence_rationale, counter_evidence, retest_finding_id, actor, created_at
		   FROM finding_verifications
		  WHERE finding_id = $1
		  ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingVerification{}
	for rows.Next() {
		v := &FindingVerification{}
		if err := rows.Scan(&v.ID, &v.FindingID, &v.VerificationStatus, &v.POELevel,
			&v.ConfidenceLevel, &v.ConfidenceRationale, &v.CounterEvidence,
			&v.RetestFindingID, &v.Actor, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
