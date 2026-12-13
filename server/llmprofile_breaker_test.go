package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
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
