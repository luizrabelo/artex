package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/luizrabelo/norma/llm"
)

// Server wiring for LLM rotation/failover (see the LLM pool design):
//   - Rotation applies only to the globally active profile (no agent binding/task pin).
//   - Bound/pinned profiles are exclusive by default; failures remain failures unless
//     llm_pool_bind_fallback enables fallback.
//   - Chain order = active profile, then remaining profiles by priority DESC, excluding pool_exclude.
//   - Circuit-breaker state is shared process-wide (s.llmHealth) and survives pool rebuilds.

// llmProfileDestHash fingerprints the destination-relevant configuration of
// a profile — the same field set llmProfileMaterialChange watches (provider
// format, endpoint, credential, model, egress proxy). Persisted breaker
// state is trusted at boot only when the fingerprint still matches the
// profile's current destination.
func llmProfileDestHash(p *db.LLMProfile) string {
	h := sha256.New()
	for _, f := range []string{p.Format, p.BaseURL, p.APIKey, p.Model, p.Proxy} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// llmProfileDestHashForID fingerprints a profile's current destination by id
// ("" when the profile cannot be read — state stamped with "" never matches
// at restore, which is the safe outcome for a deleted profile).
func llmProfileDestHashForID(pg *db.DB, id int64) string {
	if pg == nil {
		return ""
	}
	p, err := pg.ProfileByID(id)
	if err != nil || p == nil {
		return ""
	}
	return llmProfileDestHash(p)
}

// newLLMHealthRegistry builds the process-wide circuit-breaker registry, mirroring
// state into PG so a cooling-off window survives a restart. Writes are async and
// best-effort — the in-memory copy is authoritative. Each persisted row is
// stamped with the destination fingerprint it was learned against; the boot
// restore discards rows whose fingerprint no longer matches (the profile was
// repointed while down, or the row predates fingerprinting).
func newLLMHealthRegistry(pg *db.DB) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil)
	}
	persist := func(id int64, st llmpool.State) {
		h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
		if !st.OpenUntil.IsZero() {
			t := st.OpenUntil
			h.OpenUntil = &t
		}
		go func() {
			h.DestHash = llmProfileDestHashForID(pg, id)
			if err := pg.SaveLLMHealth(h); err != nil {
				log.Printf("[llmpool] failed to persist circuit-breaker state: %v", err)
			}
		}()
	}
	forget := func(id int64) {
		go func() { _ = pg.ClearLLMHealth(id) }()
	}
	reg := llmpool.NewRegistry(persist, forget)
	// Restore only windows that haven't expired (LoadLLMHealth filters), so a
	// profile that finished cooling while we were down comes back healthy.
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			// Trust the row only for the destination it was recorded
			// against: a material edit made while the process was down
			// must not resurrect the old destination's punishment (or
			// trust) for the new one. Discarded rows are deleted so the
			// decision is made once, not on every boot.
			if h.DestHash == "" || h.DestHash != llmProfileDestHashForID(pg, h.ProfileID) {
				log.Printf("[llmpool] discarding persisted circuit-breaker state for profile #%d (destination changed or unverifiable since it was recorded)", h.ProfileID)
				// Synchronous: the discard decision is made once at boot, so
				// the row must be gone before the registry is handed out —
				// an async delete could lose the race to the next persist.
				if err := pg.ClearLLMHealth(h.ProfileID); err != nil {
					log.Printf("[llmpool] failed to delete discarded circuit-breaker state for profile #%d: %v", h.ProfileID, err)
				}
				continue
			}
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] restored circuit-breaker state: profile #%d cooling until %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	return reg
}

// errLLMCircuitOpen is returned by the bare (non-pool) provider paths when
// the shared breaker for their profile is open: the destination is known to
// be failing, so the call fails fast instead of hammering it.
var errLLMCircuitOpen = errors.New("LLM provider is cooling off after recent failures (circuit breaker open); try again shortly")

// llmBreakerOpen reports whether the shared circuit breaker for profileID is
// currently open. The bare provider paths (intercept judge, side questions)
// consult it before calling: they hold a concrete provider from the
// per-profile cache, outside the failover Pool, and without this check they
// would keep hitting an endpoint the pool has already marked broken.
// Read-only by design — learning (Trip/Pass with hard-vs-transient
// classification) stays with the pool; these paths only respect the verdict.
// profileID 0 (no profile — e.g. a legacy env-only config) is never gated.
func (s *Server) llmBreakerOpen(profileID int64) bool {
	return s.llmHealth != nil && profileID != 0 && s.llmHealth.IsOpen(profileID)
}

// activeProfileIDForConfig returns the active profile's id when cfg is
// exactly that profile's config. The side-question llmDirect fallback carries
// no profile id of its own; without an exact match there is no breaker key
// to consult and the call proceeds unguarded, as before.
func (s *Server) activeProfileIDForConfig(cfg agent.Config) int64 {
	if s.m == nil || s.m.pg == nil {
		return 0
	}
	active, err := s.m.pg.ActiveProfile()
	if err != nil || active == nil {
		return 0
	}
	if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
		return active.ID
	}
	return 0
}

// poolMember builds one chain member from a profile, reusing the per-profile
// provider cache so every agent pointing at the same profile shares one provider
// (hence one rate limiter). Returns nil when the profile can't be built.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), Prov: prov,
	}
}

// poolChain reads the failover chain from the DB. headID/headProv/headCfg describe
// the member that must lead the chain — the globally active profile on the normal
// path, or an explicitly bound one when bound-profile fallback is on. The head is
// passed in (rather than resolved through the cache) so applyLLM's already-built
// provider is reused instead of duplicated.
//
// Returns nil when failover is off or the chain has fewer than two usable members
// — callers then use the bare provider, which is byte-for-byte the old behavior.
func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] failed to read profile rotation chain: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil {
		// The head is missing from PoolProfiles: either it is pool_excluded or
		// it has no api key. An explicitly bound profile still leads its own
		// chain, but pool_exclude on the globally active (default) profile is
		// honored: no rotation chain is built around it and callers fall back
		// to the bare provider (sole profile, no failover).
		p, err := s.m.pg.ProfileByID(headID)
		if err != nil || p == nil {
			return nil
		}
		if p.IsDefault && p.PoolExclude {
			log.Printf("[llmpool] active profile %q (%s) is pool_excluded; failover rotation disabled", p.Name, p.Model)
			return nil
		}
		head = p
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
		WindowTokens: headCfg.CompactionWindow(), Prov: headProv,
	}}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		// The globally active profile outranks the others when it isn't the head
		// (bound-fallback chains), so it stays the first fallback tried.
		rank := p.Priority
		if p.IsDefault {
			rank = llmpool.RankActive - 1
		}
		if m := s.poolMember(p, rank); m != nil {
			members = append(members, m)
		}
	}
	if len(members) < 2 {
		return nil // nothing to fail over to
	}
	return llmpool.New(members, s.llmHealth)
}

// poolForActive wraps the globally-active provider in the failover chain. Returns
// prov unchanged when failover is off or there's nothing to fall back to.
func (s *Server) poolForActive(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	log.Printf("[llmpool] LLM profile rotation enabled, chain (%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a BOUND profile's provider so it falls back to the chain.
// Only active when both the failover master switch and the bound-fallback switch
// are on; otherwise a bound profile stays exclusive (fails hard), which is the
// default and the documented precedence.
func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	if s.m == nil || !s.m.LLMPoolEnabled() || !s.m.LLMPoolBindFallback() {
		return prov
	}
	if pool := s.poolChain(id, prov, cfg); pool != nil {
		return pool
	}
	return prov
}

// LLMPoolMemberStatus is one chain entry as shown in the UI.
type LLMPoolMemberStatus struct {
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	Priority  int    `json:"priority"`
	Active    bool   `json:"active"`   // is the globally-activated profile
	Excluded  bool   `json:"excluded"` // pool_exclude — not a failover target
	// Health: state is "ok" | "degraded" (failing but not tripped) | "tripped".
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"` // remaining cooling-off seconds; 0 = none
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// llmPoolStatus reports the whole picture for the LLM page: whether failover is
// on, the resolved chain order, and each profile's breaker state. Excluded
// profiles are listed too (flagged), so the user can see why one isn't in line.
func (s *Server) llmPoolStatus() map[string]any {
	out := map[string]any{
		"enabled":       false,
		"bind_fallback": false,
		"chain":         []LLMPoolMemberStatus{},
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health := s.llmHealth.Snapshot()
	now := time.Now()
	// Chain order: active first, then priority DESC / id ASC — the same ordering
	// PoolProfiles applies, recomputed here so excluded ones can be shown in place.
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	return out
}

// sortPoolStatus orders the status rows exactly like the live chain: active first,
// then priority DESC, then id ASC (the incoming slice is already id-ordered, so a
// stable insertion sort on the first two keys is enough).
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}
