package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMdSingleLineCollapsesAndEscapes(t *testing.T) {
	got := mdSingleLine("a\n# b`c\\d")
	if strings.Contains(got, "\n") {
		t.Fatalf("still multiline: %q", got)
	}
	want := "a # b\\`c\\\\d"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestMdSafeParagraphEscapesHeadingsOutsideFences(t *testing.T) {
	in := "# Title\ntext\n---\n```\n# keep\n```\n## Sub"
	want := "\\# Title\ntext\n\\---\n```\n# keep\n```\n\\## Sub"
	if got := mdSafeParagraph(in); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFindingsMarkdownEscapesFreeFields(t *testing.T) {
	f := &db.DBFinding{
		Name:            "Evil\n# Injected Heading",
		Severity:        "high",
		Status:          "open\n## also injected",
		TaskDescription: "task\n# no",
		Summary:         "ok text\n\n# Injected Section\nmore",
		CreatedAt:       time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	out := FindingsMarkdown([]*db.DBFinding{f}, time.Now())
	for _, bad := range []string{"\n# Injected Heading", "\n## Injected Section", "\n## also injected", "\n# no"} {
		if strings.Contains(out, bad) {
			t.Fatalf("report contains injected heading %q:\n%s", bad, out)
		}
	}
}
