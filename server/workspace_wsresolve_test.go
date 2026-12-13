package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWsResolveRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "work")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{base, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(base, "sub"), filepath.Join(base, "inside-link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	s := &Server{m: &Manager{dir: base}}

	if _, ok := s.wsResolve("escape/secret.txt"); ok {
		t.Fatal("symlink escaping the workspace root must be rejected")
	}
	if _, ok := s.wsResolve("escape"); ok {
		t.Fatal("symlink target outside the root must be rejected")
	}
	// A not-yet-existing path under an escaping symlink is rejected too: the
	// nearest existing ancestor resolves outside the real base.
	if _, ok := s.wsResolve("escape/new-file.txt"); ok {
		t.Fatal("new file under escaping symlink must be rejected")
	}
	// A symlink staying inside the root keeps working.
	if _, ok := s.wsResolve("inside-link"); !ok {
		t.Fatal("internal symlink should be accepted")
	}
	// Plain lexical traversal remains confined.
	if _, ok := s.wsResolve("../outside/secret.txt"); ok {
		t.Fatal("dot-dot traversal must be rejected")
	}
}
