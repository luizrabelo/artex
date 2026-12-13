package evidence

import (
	"strings"
	"testing"
)

func TestWriteBodyBoundsReadAtExpectedLength(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	// Oversize: aborts at the limit instead of materializing the whole body.
	if _, err := s.writeBody(strings.NewReader("hello world"), 5, ""); err == nil {
		t.Fatal("oversize body should be rejected")
	}
	// Exact fit is accepted and content-addressed.
	h, err := s.writeBody(strings.NewReader("hello"), 5, "")
	if err != nil {
		t.Fatalf("exact-fit body should pass: %v", err)
	}
	if len(h) != 64 {
		t.Fatalf("unexpected hash %q", h)
	}
	// Short body is still rejected as incomplete.
	if _, err := s.writeBody(strings.NewReader("hi"), 5, ""); err == nil {
		t.Fatal("short body should be rejected")
	}
	// Unknown length fails closed instead of reading unbounded.
	if _, err := s.writeBody(strings.NewReader("hello"), -1, ""); err == nil {
		t.Fatal("negative expected length should be rejected")
	}
}
