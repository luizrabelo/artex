package report

import (
	"strings"
	"testing"
)

func TestMdFenceExceedsContentBackticks(t *testing.T) {
	if got := mdFence("plain evidence"); got != "```" {
		t.Fatalf("plain content fence = %q, want three backticks", got)
	}
	if got := mdFence("has ``` inside"); got != "````" {
		t.Fatalf("fenced content fence = %q, want four backticks", got)
	}
	if got := mdFence("````` five"); got != "``````" {
		t.Fatalf("five-backtick content fence = %q, want six backticks", got)
	}
}

func TestFencedBlockCannotBreakOut(t *testing.T) {
	evil := "before\n```\n# injected heading\n```\nafter"
	block := fencedBlock(evil)
	if !strings.HasPrefix(block, "````\n") || !strings.HasSuffix(block, "\n````\n\n") {
		t.Fatalf("block not wrapped in a four-backtick fence: %q", block)
	}
	if !strings.Contains(block, evil) {
		t.Fatalf("content not preserved verbatim: %q", block)
	}
}
