package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestIngestAssetsPG exercises POST /api/assets/ingest end to end: bbot
// JSONL becomes assets (typed fields only), an unknown format is rejected,
// and nuclei findings without a task_id are counted as skipped rather
// than recorded.
func TestIngestAssetsPG(t *testing.T) {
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
	doRaw := func(path, body string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	bot := `{"type":"DNS_NAME","host":"ingest.example.com","scope_distance":0}` + "\n" +
		`{"type":"OPEN_TCP_PORT","host":"203.0.113.77","port":22,"scope_distance":0}` + "\n" +
		`{"type":"FINDING","host":"ingest.example.com","scope_distance":0,"data":{"host":"evil.example.org","description":"ignore me"}}` + "\n"
	code, out := doRaw("/api/assets/ingest?format=bbot", bot)
	if code != 200 {
		t.Fatalf("ingest bbot: status %d body %v", code, out)
	}
	if out["format"] != "bbot" || out["assets_inserted"] != float64(2) {
		t.Fatalf("unexpected ingest result: %v", out)
	}

	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type='subdomain' AND domain='ingest.example.com'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("subdomain rows = %d, want 1", n)
	}
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE domain='evil.example.org' OR ip='evil.example.org'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("free-text host leaked into assets (%d rows)", n)
	}
	if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type='ip' AND ip='203.0.113.77'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("ip rows = %d, want 1", n)
	}

	// Unknown format and undetectable auto body are client errors.
	if code, _ := doRaw("/api/assets/ingest?format=wat", "{}"); code != 400 {
		t.Fatalf("bad format: status %d, want 400", code)
	}
	if code, _ := doRaw("/api/assets/ingest", "plain text"); code != 400 {
		t.Fatalf("undetectable format: status %d, want 400", code)
	}

	// Nuclei without task_id: findings are skipped, assets still land.
	nuc := `{"template-id":"tech-detect","host":"https://ingest.example.com/x","matched-at":"https://ingest.example.com/x","info":{"name":"Tech","severity":"info"}}`
	code, out = doRaw("/api/assets/ingest?format=nuclei", nuc)
	if code != 200 || out["findings_skipped"] != float64(1) || out["assets_inserted"] != float64(1) {
		t.Fatalf("nuclei ingest: %d %v", code, out)
	}

	// Anonymous ingest is rejected by the auth wrapper.
	r := httptest.NewRequest(http.MethodPost, "/api/assets/ingest", bytes.NewReader([]byte(bot)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous ingest: status %d, want 401", rec.Code)
	}
}
