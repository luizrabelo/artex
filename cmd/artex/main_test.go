package main

import (
	"context"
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
