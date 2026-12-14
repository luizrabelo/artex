package server

import (
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Regression (llm-stored-key-arbitrary-base-url): the pure predicate decides
// when saving a profile would send the STORED api_key to a NEW endpoint —
// the combination that exfiltrates the credential to whatever base_url
// points at. Everything else (create, no stored key, replacement key in the
// same edit, cosmetic URL differences) must not demand step-up.
func TestLLMProfileNeedsBaseURLStepUp(t *testing.T) {
	stored := &db.LLMProfile{BaseURL: "https://api.example.com/v1", APIKey: "sk-stored"}
	cases := []struct {
		name       string
		stored     *db.LLMProfile
		next       *db.LLMProfile
		nextAPIKey string
		want       bool
	}{
		{"create never needs step-up", nil, &db.LLMProfile{BaseURL: "https://x.example/v1"}, "", false},
		{"no stored key: nothing to leak", &db.LLMProfile{BaseURL: "https://api.example.com/v1"},
			&db.LLMProfile{BaseURL: "https://other.example/v1"}, "", false},
		{"new key supplied: re-registration", stored,
			&db.LLMProfile{BaseURL: "https://other.example/v1"}, "sk-new", false},
		{"same endpoint, key kept", stored,
			&db.LLMProfile{BaseURL: "https://api.example.com/v1"}, "", false},
		{"trailing slash is cosmetic", stored,
			&db.LLMProfile{BaseURL: "https://api.example.com/v1/"}, "", false},
		{"case is cosmetic", stored,
			&db.LLMProfile{BaseURL: "HTTPS://API.EXAMPLE.COM/V1"}, "", false},
		{"new endpoint, stored key kept: step-up", stored,
			&db.LLMProfile{BaseURL: "https://attacker.example/v1"}, "", true},
		{"blanked endpoint, stored key kept: step-up", stored,
			&db.LLMProfile{BaseURL: ""}, "", true},
	}
	for _, tc := range cases {
		if got := llmProfileNeedsBaseURLStepUp(tc.stored, tc.next, tc.nextAPIKey); got != tc.want {
			t.Errorf("%s: llmProfileNeedsBaseURLStepUp = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func cleanupProfileStepUpThrottle() {
	loginThrottle.recordSuccessKeys(stepUpTestIP, stepUpThrottleKey("llm-profile-baseurl", ""))
}

// Integration (PG-gated like the PR33 step-up tests): retargeting base_url
// while keeping the stored key is refused without the operator password
// (400), with a wrong password (401), and accepted with the correct one.
// The same edit with a replacement key needs no step-up.
func TestSaveProfileBaseURLChangeRequiresStepUp(t *testing.T) {
	s := newStepUpServer(t)
	cleanup := seedStepUpPassword(t, s)
	defer cleanup()
	defer cleanupProfileStepUpThrottle()

	pg := s.m.pg
	id, err := pg.SaveProfile(&db.LLMProfile{
		Name: "stepup-baseurl", Format: "openai", Model: "m",
		BaseURL: "https://old.example/v1", APIKey: "sk-stored-key-1234",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) }()
	idStr := strconv.FormatInt(id, 10)

	save := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.pgSaveProfile(w, newStepUpAuthedRequest(t, s, "/api/llm/profiles", body))
		return w
	}
	base := func(extra string) string {
		return `{"id":` + idStr + `,"name":"stepup-baseurl","format":"openai","model":"m","base_url":"https://old.example/v1"` + extra + `}`
	}
	retarget := func(extra string) string {
		return `{"id":` + idStr + `,"name":"stepup-baseurl","format":"openai","model":"m","base_url":"https://new.example/v1"` + extra + `}`
	}

	// Same endpoint, key kept: no step-up needed.
	if w := save(base(``)); w.Code != 200 {
		t.Fatalf("same endpoint = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	// New endpoint, stored key kept, no password: refused before saving.
	if w := save(retarget(``)); w.Code != 400 {
		t.Fatalf("retarget without password = %d, want 400; body=%s", w.Code, w.Body.String())
	}
	// Wrong password: refused, endpoint unchanged.
	if w := save(retarget(`,"password":"wrong guess"`)); w.Code != 401 {
		t.Fatalf("retarget with wrong password = %d, want 401; body=%s", w.Code, w.Body.String())
	}
	if st, err := pg.ProfileByID(id); err != nil || st.BaseURL != "https://old.example/v1" {
		t.Fatalf("after refused retargets: base_url=%q err=%v, want unchanged", st.BaseURL, err)
	}
	// Correct password: accepted, and the stored key survives the edit.
	if w := save(retarget(`,"password":"` + stepUpTestPassword + `"`)); w.Code != 200 {
		t.Fatalf("retarget with correct password = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if st, err := pg.ProfileByID(id); err != nil || st.BaseURL != "https://new.example/v1" || st.APIKey != "sk-stored-key-1234" {
		t.Fatalf("after step-up retarget: %+v err=%v", st, err)
	}
	// Replacement key + new endpoint in one edit: re-registration, no step-up.
	if w := save(`{"id":` + idStr + `,"name":"stepup-baseurl","format":"openai","model":"m","base_url":"https://third.example/v1","api_key":"sk-replacement-9999"}`); w.Code != 200 {
		t.Fatalf("retarget with replacement key = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if st, err := pg.ProfileByID(id); err != nil || st.APIKey != "sk-replacement-9999" {
		t.Fatalf("after re-registration: api_key=%q err=%v", st.APIKey, err)
	}
}
