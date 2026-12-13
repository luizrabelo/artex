package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/luizrabelo/norma/llm"
)

// A material edit changes where requests go (provider/endpoint/key/model/
// proxy); anything else must leave the breaker's memory of the destination
// intact.
func TestLLMProfileMaterialChange(t *testing.T) {
	base := &db.LLMProfile{
		ID: 7, Name: "p", Format: "openai", BaseURL: "https://api.example.com",
		APIKey: "k1", Model: "m1", Proxy: "http://proxy:8080", Priority: 3,
	}
	cases := []struct {
		name   string
		mutate func(*db.LLMProfile)
		want   bool
	}{
		{"identical", func(p *db.LLMProfile) {}, false},
		{"format", func(p *db.LLMProfile) { p.Format = "anthropic" }, true},
		{"base_url", func(p *db.LLMProfile) { p.BaseURL = "https://other.example.com" }, true},
		{"api_key", func(p *db.LLMProfile) { p.APIKey = "k2" }, true},
		{"model", func(p *db.LLMProfile) { p.Model = "m2" }, true},
		{"proxy", func(p *db.LLMProfile) { p.Proxy = "http://proxy2:8080" }, true},
		{"proxy cleared", func(p *db.LLMProfile) { p.Proxy = "" }, true},
		{"priority only", func(p *db.LLMProfile) { p.Priority = 9 }, false},
		{"name only", func(p *db.LLMProfile) { p.Name = "renamed" }, false},
		{"rate only", func(p *db.LLMProfile) { p.RatePerSecond = 42 }, false},
		{"pool_exclude only", func(p *db.LLMProfile) { p.PoolExclude = true }, false},
	}
	for _, tc := range cases {
		next := *base
		tc.mutate(&next)
		if got := llmProfileMaterialChange(base, &next); got != tc.want {
			t.Errorf("%s: materialChange=%v want %v", tc.name, got, tc.want)
		}
	}
	if llmProfileMaterialChange(nil, base) || llmProfileMaterialChange(base, nil) {
		t.Error("nil (create) must never count as a material change")
	}
}

// Wiring through the legacy save path: a destination change on the default
// profile resets its breaker; a no-op save preserves the learned state.
func TestSaveLLMConfigResetsBreakerOnMaterialChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := &Server{m: m, llmHealth: llmpool.NewRegistry(nil, nil)}

	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "default", Format: "openai", BaseURL: "https://old.example.com",
		APIKey: "k1", Model: "m1", IsDefault: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	cfg := agent.Config{Format: llm.FormatOpenAI, BaseURL: "https://old.example.com", APIKey: "k1", Model: "m1"}

	// Open the breaker on the current destination.
	s.llmHealth.Trip(id, "connection refused", true)
	if !s.llmHealth.IsOpen(id) {
		t.Fatal("breaker must be open after a hard trip")
	}
	// Re-saving the SAME destination preserves the learned state.
	if err := s.saveLLMConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !s.llmHealth.IsOpen(id) {
		t.Fatal("no-op save must preserve breaker state")
	}
	// Pointing the profile at a new endpoint invalidates the old destination's
	// punishment immediately (same profile id).
	cfg.BaseURL = "https://new.example.com"
	if err := s.saveLLMConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if s.llmHealth.IsOpen(id) {
		t.Fatal("material edit must reset the breaker for this profile")
	}
	if st := s.llmHealth.Get(id); st.Trips != 0 || st.Fails != 0 || st.LastError != "" {
		t.Fatalf("breaker state must be fully cleared after material edit, got %+v", st)
	}
}

// The destination fingerprint must be stable for an unchanged destination
// and change with every material field (same set as TestLLMProfileMaterialChange).
func TestLLMProfileDestHash(t *testing.T) {
	base := &db.LLMProfile{
		ID: 7, Name: "p", Format: "openai", BaseURL: "https://api.example.com",
		APIKey: "k1", Model: "m1", Proxy: "http://proxy:8080", Priority: 3,
	}
	h0 := llmProfileDestHash(base)
	if h0 == "" || h0 != llmProfileDestHash(base) {
		t.Fatal("hash must be non-empty and deterministic")
	}
	mustChange := []struct {
		name   string
		mutate func(*db.LLMProfile)
	}{
		{"format", func(p *db.LLMProfile) { p.Format = "anthropic" }},
		{"base_url", func(p *db.LLMProfile) { p.BaseURL = "https://other.example.com" }},
		{"api_key", func(p *db.LLMProfile) { p.APIKey = "k2" }},
		{"model", func(p *db.LLMProfile) { p.Model = "m2" }},
		{"proxy", func(p *db.LLMProfile) { p.Proxy = "" }},
	}
	for _, tc := range mustChange {
		next := *base
		tc.mutate(&next)
		if got := llmProfileDestHash(&next); got == h0 {
			t.Errorf("%s: hash must change when a material field changes", tc.name)
		}
	}
	// Non-material fields must not churn the fingerprint (a priority reorder
	// must not invalidate learned breaker state at the next boot).
	for name, mutate := range map[string]func(*db.LLMProfile){
		"name":     func(p *db.LLMProfile) { p.Name = "renamed" },
		"priority": func(p *db.LLMProfile) { p.Priority = 99 },
	} {
		next := *base
		mutate(&next)
		if got := llmProfileDestHash(&next); got != h0 {
			t.Errorf("%s: hash must be stable across non-material edits", name)
		}
	}
}

// Boot restore must not resurrect breaker state learned against a previous
// destination of the same profile (edited while the process was down).
func TestBootRestoreDiscardsStateAfterDestinationChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	prof := &db.LLMProfile{
		Name: "restore-fixture", Format: "openai", BaseURL: "https://old.example.com",
		APIKey: "k1", Model: "m1",
	}
	id, err := m.pg.SaveProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	prof.ID = id
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	openUntil := time.Now().Add(time.Hour)
	if err := m.pg.SaveLLMHealth(db.LLMHealth{
		ProfileID: id, Trips: 1, OpenUntil: &openUntil, LastError: "connection refused",
		DestHash: llmProfileDestHash(prof),
	}); err != nil {
		t.Fatal(err)
	}
	// Unchanged destination: the window IS restored.
	if reg := newLLMHealthRegistry(m.pg); !reg.IsOpen(id) {
		t.Fatal("unchanged destination must restore the cooling-off window")
	}
	// Repoint the profile while "down", then boot again: the old destination's
	// punishment must not carry over.
	prof.BaseURL = "https://new.example.com"
	if _, err := m.pg.SaveProfile(prof); err != nil {
		t.Fatal(err)
	}
	if reg := newLLMHealthRegistry(m.pg); reg.IsOpen(id) {
		t.Fatal("restore must discard state recorded against the previous destination")
	}
	// And the discarded row does not linger to be reconsidered next boot.
	rows, err := m.pg.LoadLLMHealth()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range rows {
		if h.ProfileID == id {
			t.Fatal("discarded restore row must be deleted")
		}
	}
}
