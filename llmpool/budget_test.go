package llmpool

import (
	"context"
	"errors"
	"testing"

	"github.com/luizrabelo/norma/llm"
)

func TestAttemptBudgetConsume(t *testing.T) {
	bg := context.Background()
	if !ConsumeAttempt(bg) || !ConsumeAttempt(bg) {
		t.Fatal("no budget installed must never block (legacy behavior)")
	}
	if _, ok := AttemptBudgetLeft(bg); ok {
		t.Fatal("no budget must report ok=false")
	}

	ctx := WithAttemptBudget(bg, 2)
	if left, ok := AttemptBudgetLeft(ctx); !ok || left != 2 {
		t.Fatalf("left = %d,%v want 2,true", left, ok)
	}
	if !ConsumeAttempt(ctx) || !ConsumeAttempt(ctx) {
		t.Fatal("first two consumes must pass")
	}
	if left, _ := AttemptBudgetLeft(ctx); left != 0 {
		t.Fatalf("left = %d after two consumes, want 0", left)
	}
	if ConsumeAttempt(ctx) {
		t.Fatal("exhausted budget must refuse")
	}

	// An ancestor's budget is never replaced by an inner install.
	inner := WithAttemptBudget(ctx, 99)
	if left, _ := AttemptBudgetLeft(inner); left >= 99 {
		t.Fatalf("inner install replaced the shared budget: left=%d", left)
	}
	// The same budget is visible through derived contexts (shared counter).
	child := context.WithValue(ctx, struct{ k string }{"k"}, "v")
	if left, _ := AttemptBudgetLeft(child); left >= 0 {
		t.Fatalf("child ctx must share the (exhausted) counter: left=%d", left)
	}
}

// The pool draws one attempt per failover beyond the first member; with a
// budget of 1 the third member is never consulted.
func TestPoolAttemptBudgetStopsFailover(t *testing.T) {
	mk := func() (*Pool, []*fakeProv) {
		a, b, c := failProv("a", 503), failProv("b", 503), failProv("c", 503)
		p := New([]*Member{member(1, "a", 30, a), member(2, "b", 20, b), member(3, "c", 10, c)}, NewRegistry(nil, nil))
		return p, []*fakeProv{a, b, c}
	}

	p, provs := mk()
	ctx := WithAttemptBudget(context.Background(), 1)
	if _, err := drain(p.Stream(ctx, llm.CompletionRequest{})); !errors.Is(err, ErrExhausted) {
		t.Fatalf("Stream err = %v, want ErrExhausted", err)
	}
	if provs[0].calls != 1 || provs[1].calls != 1 || provs[2].calls != 0 {
		t.Fatalf("Stream calls = %d/%d/%d, want 1/1/0", provs[0].calls, provs[1].calls, provs[2].calls)
	}

	p, provs = mk()
	ctx = WithAttemptBudget(context.Background(), 1) // fresh: the Stream run spent its own
	if _, _, _, err := p.Complete(ctx, llm.CompletionRequest{}); !errors.Is(err, ErrExhausted) {
		t.Fatalf("Complete err = %v, want ErrExhausted", err)
	}
	if provs[0].calls != 1 || provs[1].calls != 1 || provs[2].calls != 0 {
		t.Fatalf("Complete calls = %d/%d/%d, want 1/1/0", provs[0].calls, provs[1].calls, provs[2].calls)
	}
}

// Without any caller-installed budget the pool installs the generous
// default, which does not bite a short chain — behavior is unchanged.
func TestPoolDefaultBudgetDoesNotBiteShortChain(t *testing.T) {
	a, b, c := failProv("a", 503), failProv("b", 503), failProv("c", 503)
	p := New([]*Member{member(1, "a", 30, a), member(2, "b", 20, b), member(3, "c", 10, c)}, NewRegistry(nil, nil))
	if _, err := drain(p.Stream(context.Background(), llm.CompletionRequest{})); !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want ErrExhausted", err)
	}
	if a.calls != 1 || b.calls != 1 || c.calls != 1 {
		t.Fatalf("calls = %d/%d/%d, want every member tried once", a.calls, b.calls, c.calls)
	}
}
