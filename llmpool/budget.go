package llmpool

import (
	"context"
	"sync/atomic"
)

// Total attempt budget for one logical request, shared across this codebase's
// retry layers. Before this, every layer retried with its own independent
// counter — intent reruns (engine) multiplied same-provider safe-window
// replays (task routing) multiplied pool failovers — so a persistently
// failing provider amplified calls (cost and latency) far beyond what any
// single layer's settings suggest, with no shared ceiling.
//
// The budget counts EXTRA attempts beyond the first, across the layers this
// package and its callers control:
//   - pool failover: each chain member tried after the first;
//   - task routing: each same-provider safe-window replay;
//   - engine: each whole-intent rerun after model_error.
//
// Layers inside the norma SDK (connect retries, empty-response retries) run
// per provider attempt and are not intercepted here; they multiply each
// budgeted attempt by their own configured factors. So the effective ceiling
// of provider HTTP attempts per logical request is roughly
// (1 + DefaultAttemptBudget) × (connect factor) × (empty factor), each factor
// configurable per profile — bounded and visible, instead of the previous
// unbounded product of independent counters (with every layer at its clamp
// maximum the old product could reach thousands).
//
// DefaultAttemptBudget leaves generous headroom over healthy-path behavior
// (a 3-profile chain with default stream replays and intent reruns uses
// well under a quarter of it); it only bites under persistent failure with
// extreme layer settings.

// DefaultAttemptBudget is the number of extra attempts one logical request
// may spend across all budgeted layers before retries/failovers stop.
const DefaultAttemptBudget = 24

type attemptBudgetKey struct{}

// attemptBudget is a single counter shared by pointer through the context
// chain, so every layer of one logical request draws from the same pool.
type attemptBudget struct {
	left atomic.Int64
}

// WithAttemptBudget returns ctx carrying a fresh budget of n extra attempts.
// If ctx already carries one (installed by an ancestor — e.g. the engine
// around a whole intent), it is kept as-is: the outermost, widest scope owns
// the budget, which is what makes the sharing work.
func WithAttemptBudget(ctx context.Context, n int) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(attemptBudgetKey{}).(*attemptBudget); ok {
		return ctx
	}
	b := &attemptBudget{}
	b.left.Store(int64(n))
	return context.WithValue(ctx, attemptBudgetKey{}, b)
}

// ConsumeAttempt spends one extra attempt from ctx's budget. It reports
// whether the attempt may proceed: with no budget installed it always
// returns true (legacy unbounded behavior for unwired call paths); with one,
// it returns true while attempts remain and false once exhausted — callers
// then stop retrying/failing over and surface the current error instead.
// Safe for concurrent use (one request's layers are sequential, but a shared
// ctx across goroutines must still be race-free).
func ConsumeAttempt(ctx context.Context) bool {
	if ctx == nil {
		return true
	}
	b, ok := ctx.Value(attemptBudgetKey{}).(*attemptBudget)
	if !ok || b == nil {
		return true
	}
	return b.left.Add(-1) >= 0
}

// AttemptBudgetLeft reports the remaining extra attempts in ctx's budget.
// The second result is false when no budget is installed.
func AttemptBudgetLeft(ctx context.Context) (int64, bool) {
	if ctx == nil {
		return 0, false
	}
	b, ok := ctx.Value(attemptBudgetKey{}).(*attemptBudget)
	if !ok || b == nil {
		return 0, false
	}
	return b.left.Load(), true
}
