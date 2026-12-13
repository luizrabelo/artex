package main

import (
	"context"
	"os"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// Help invocations exit from flag parsing without starting the service, so
// they must be recognized here and never consume post-update startup attempts
// (the self-update smoke test runs the binary with -h).
func TestWantsHelp(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"-addr", ":8787"}, false},
		{[]string{"-h"}, true},
		{[]string{"-help"}, true},
		{[]string{"--help"}, true},
		{[]string{"-h=true"}, true},
		{[]string{"--help=false"}, true},
		{[]string{"-addr", ":8787", "-h"}, true},
		{[]string{"-addr=help"}, false},         // a VALUE that reads "help" is not the help flag
		{[]string{"help"}, false},               // positional arg, no dash
		{[]string{"-data", "/tmp/help"}, false}, // value mentioning help in a path
		{[]string{"-proxy", ""}, false},         // empty value
		{[]string{"-addr", "-h"}, true},         // flag package errors on the missing value either way; treat as help
	}
	for _, tc := range cases {
		if got := wantsHelp(tc.args); got != tc.want {
			t.Errorf("wantsHelp(%q) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestScrubStartupSecrets(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://u:s3cr3t@h/db")
	t.Setenv("ANTHROPIC_API_KEY", "sk-secret")
	t.Setenv("OPENAI_API_KEY", "sk-secret")
	t.Setenv("ARTEX_CUSTOM_TOKEN", "tok-secret")
	t.Setenv("ARTEX_LLM_PROVIDER", "anthropic") // not secret-bearing: must survive
	t.Setenv("PATH", os.Getenv("PATH"))         // not secret-bearing: must survive

	if got := scrubStartupSecrets(); got != 4 {
		t.Fatalf("scrubbed %d vars, want 4", got)
	}
	for _, name := range []string{"ARTEX_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ARTEX_CUSTOM_TOKEN"} {
		if _, ok := os.LookupEnv(name); ok {
			t.Errorf("%s should have been scrubbed from the process environment", name)
		}
	}
	if v, ok := os.LookupEnv("ARTEX_LLM_PROVIDER"); !ok || v != "anthropic" {
		t.Errorf("ARTEX_LLM_PROVIDER must survive the scrub, got %q ok=%v", v, ok)
	}
	if _, ok := os.LookupEnv("PATH"); !ok {
		t.Error("PATH must survive the scrub")
	}
}

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}
