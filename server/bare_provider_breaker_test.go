package server

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
)

// The bare-provider gate is a pure read of shared breaker state: closed when
// the profile is healthy/unknown, gated only for the tripped profile, and
// never gated without an id or a registry.
func TestLLMBreakerOpenGate(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	s := &Server{llmHealth: reg}

	if s.llmBreakerOpen(7) {
		t.Fatal("unknown profile must not be gated")
	}
	if s.llmBreakerOpen(0) {
		t.Fatal("profile 0 must never be gated")
	}
	reg.Trip(7, "connection refused", true)
	if !s.llmBreakerOpen(7) {
		t.Fatal("tripped profile must be gated")
	}
	if s.llmBreakerOpen(8) {
		t.Fatal("gate must be per-profile")
	}
	reg.Reset(7)
	if s.llmBreakerOpen(7) {
		t.Fatal("reset profile must be ungated")
	}
	if (&Server{}).llmBreakerOpen(7) {
		t.Fatal("nil registry must not gate (fail-open for unwired servers)")
	}
}

// Wiring through the side-question provider: an open breaker short-circuits
// before any provider call; resetting it serves again.
func TestSideProviderBreakerGate(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := &Server{
		m:             m,
		llmHealth:     llmpool.NewRegistry(nil, nil),
		provByProfile: map[int64]*provEntry{},
	}

	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "side-gate-fixture", Format: "openai", BaseURL: "https://api.example.com",
		APIKey: "k1", Model: "m1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		t.Fatal("fixture profile must load")
	}
	model := sideModel(cfg, id, "side-gate-fixture")

	p, err := s.sideProvider(model)
	if err != nil || p == nil {
		t.Fatalf("healthy breaker must serve the provider: p=%v err=%v", p, err)
	}
	s.llmHealth.Trip(id, "connection refused", true)
	p, err = s.sideProvider(model)
	if !errors.Is(err, errLLMCircuitOpen) || p != nil {
		t.Fatalf("open breaker must fail fast: p=%v err=%v", p, err)
	}
	s.llmHealth.Reset(id)
	p, err = s.sideProvider(model)
	if err != nil || p == nil {
		t.Fatalf("reset breaker must serve the provider again: p=%v err=%v", p, err)
	}
}
