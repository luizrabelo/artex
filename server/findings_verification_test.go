package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestFindingVerificationPG exercises verified findings end to end: shape
// validation at the API, POE/confidence/counter-evidence persistence,
// retest linkage, actor attribution, history, list filters, and the
// verified_by/at lifecycle.
func TestFindingVerificationPG(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	pg := m.pg

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	fid, err := pg.AddFinding(0, 0, "sqli", "Verification test finding", "high", "summary", "evidence", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Exec(`DELETE FROM findings WHERE id = $1`, fid) //nolint:errcheck
	retestID, err := pg.AddFinding(0, 0, "sqli", "Verification retest finding", "high", "summary", "evidence", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Exec(`DELETE FROM findings WHERE id = $1`, retestID) //nolint:errcheck

	base := "/api/exploration/findings/"
	vid := fmt.Sprintf("%d", fid)

	// Default state: unverified, no POE.
	got, err := pg.GetFinding(fid)
	if err != nil || got == nil {
		t.Fatalf("get finding: %v %v", got, err)
	}
	if got.VerificationStatus != db.VerificationUnverified || got.POELevel != "" {
		t.Fatalf("defaults: status=%q poe=%q", got.VerificationStatus, got.POELevel)
	}

	// Invalid shapes are 400s, never persisted.
	bad := []map[string]any{
		{"verification_status": "done"},
		{"verification_status": "verified", "poe_level": "none", "confidence_rationale": "x"},
		{"verification_status": "verified", "poe_level": "observed"},
		{"verification_status": "refuted", "confidence_rationale": "x"},
		{"verification_status": "verifying", "retest_finding_id": 999999999},
	}
	for i, body := range bad {
		if code, out := do("POST", base+vid+"/verification", body); code != 400 {
			t.Fatalf("bad case %d: code=%d body=%v", i, code, out)
		}
	}
	if code, _ := do("POST", base+"999999999/verification", map[string]any{"verification_status": "verifying"}); code != 404 {
		t.Fatalf("missing finding code=%d, want 404", code)
	}

	// Verified with POE + rationale + retest linkage.
	code, out := do("POST", base+vid+"/verification", map[string]any{
		"verification_status":   "verified",
		"poe_level":             "reproduced",
		"confidence_level":      "high",
		"confidence_rationale":  "reproduced twice from a clean container",
		"counter_evidence":      "WAF logs show no blocking rule fired",
		"retest_finding_id":     retestID,
	})
	if code != 200 {
		t.Fatalf("set verified code=%d body=%v", code, out)
	}
	fdto, _ := out["finding"].(map[string]any)
	if fdto == nil || fdto["verification_status"] != "verified" || fdto["poe_level"] != "reproduced" ||
		fdto["confidence_level"] != "high" || fdto["verified_by"] != "ARTEX" ||
		fdto["retest_finding_id"] != fmt.Sprintf("%d", retestID) || fdto["verified_at"] == nil || fdto["verified_at"] == "" {
		t.Fatalf("response finding verification fields wrong: %v", fdto)
	}

	// Detail endpoint carries the same fields.
	code, out = do("GET", base+vid, nil)
	if code != 200 {
		t.Fatalf("get finding code=%d body=%v", code, out)
	}
	if out["verification_status"] != "verified" || out["poe_level"] != "reproduced" {
		t.Fatalf("detail verification fields: status=%v poe=%v", out["verification_status"], out["poe_level"])
	}

	// History: one entry, actor-attributed.
	code, out = do("GET", base+vid+"/verifications", nil)
	if code != 200 {
		t.Fatalf("history code=%d", code)
	}
	hist, _ := out["verifications"].([]any)
	if len(hist) != 1 {
		t.Fatalf("history len=%d want 1 (%v)", len(hist), out)
	}
	h0, _ := hist[0].(map[string]any)
	if h0["verification_status"] != "verified" || h0["actor"] != "ARTEX" || h0["poe_level"] != "reproduced" {
		t.Fatalf("history entry wrong: %v", h0)
	}

	// Filters see the new columns.
	page, total, err := pg.ListFindingsPage(db.FindingFilter{Verification: "verified", POE: "reproduced"}, 1, 500)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range page {
		if f.ID == fid {
			found = true
		}
	}
	if !found || total < 1 {
		t.Fatalf("verified+reproduced filter missed finding (found=%v total=%d)", found, total)
	}

	// Back to unverified clears verified_by/at.
	code, _ = do("POST", base+vid+"/verification", map[string]any{"verification_status": "unverified"})
	if code != 200 {
		t.Fatalf("reset unverified code=%d", code)
	}
	got, err = pg.GetFinding(fid)
	if err != nil || got == nil {
		t.Fatal(err)
	}
	if got.VerificationStatus != db.VerificationUnverified || got.VerifiedBy != "" || got.VerifiedAt != nil {
		t.Fatalf("after reset: status=%q by=%q at=%v", got.VerificationStatus, got.VerifiedBy, got.VerifiedAt)
	}
	hist2, err := pg.ListFindingVerifications(fid)
	if err != nil || len(hist2) != 2 {
		t.Fatalf("history after reset len=%v err=%v", hist2, err)
	}
}
