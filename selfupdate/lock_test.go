package selfupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func swapLockPath(p Paths) string {
	return filepath.Join(p.Dir, swapLockName)
}

func TestSwapLockExcludesConcurrentAcquire(t *testing.T) {
	p := testPaths(t)
	release, err := acquireSwapLock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireSwapLock(p); err == nil {
		t.Fatal("second acquire must fail while the lock is held")
	}
	release()
	if _, err := os.Stat(swapLockPath(p)); !os.IsNotExist(err) {
		t.Fatalf("release must remove the lock file (stat err=%v)", err)
	}
	release2, err := acquireSwapLock(p)
	if err != nil {
		t.Fatalf("acquire after release must succeed: %v", err)
	}
	release2()
}

// A lock left by a killed process is stolen once it is older than the stale
// window, so one crash cannot wedge updates forever.
func TestSwapLockStealsStaleLock(t *testing.T) {
	p := testPaths(t)
	stale := fmt.Sprintf("pid=999999 since=%s\n", time.Now().Add(-2*time.Hour).UTC().Format(time.RFC3339Nano))
	if err := os.WriteFile(swapLockPath(p), []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	release, err := acquireSwapLock(p)
	if err != nil {
		t.Fatalf("stale lock should be stolen: %v", err)
	}
	// The stale holder's release must NOT remove our lock (token check).
	raw, err := os.ReadFile(swapLockPath(p))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) == stale {
		t.Fatal("stolen lock must carry the new holder's token")
	}
	release()
	if _, err := os.Stat(swapLockPath(p)); !os.IsNotExist(err) {
		t.Fatalf("release after steal must remove the file (stat err=%v)", err)
	}
}

// A fresh foreign lock (a live parallel instance) is never stolen.
func TestSwapLockKeepsFreshForeignLock(t *testing.T) {
	p := testPaths(t)
	fresh := fmt.Sprintf("pid=999999 since=%s\n", time.Now().UTC().Format(time.RFC3339Nano))
	if err := os.WriteFile(swapLockPath(p), []byte(fresh), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireSwapLock(p); err == nil {
		t.Fatal("a fresh foreign lock must block acquisition")
	}
	raw, err := os.ReadFile(swapLockPath(p))
	if err != nil || string(raw) != fresh {
		t.Fatalf("fresh foreign lock must be left untouched: %q err=%v", raw, err)
	}
}

// Releasing an already-stolen lock is a no-op for the new holder's file:
// the token comparison protects it.
func TestSwapLockReleaseKeepsSuccessorsLock(t *testing.T) {
	p := testPaths(t)
	release1, err := acquireSwapLock(p)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a successor somehow holding the file (stolen + reacquired):
	// overwrite with a different token, then release the first.
	other := "pid=4242 since=2026-01-01T00:00:00Z\n"
	if err := os.WriteFile(swapLockPath(p), []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	release1()
	raw, err := os.ReadFile(swapLockPath(p))
	if err != nil || string(raw) != other {
		t.Fatalf("release must not remove a successor's lock: %q err=%v", raw, err)
	}
}

func TestUniqueSwapTmpIsUniquePerAttempt(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		tmp := uniqueSwapTmp("/dir/artex")
		if !strings.HasPrefix(tmp, "/dir/artex.swap.") {
			t.Fatalf("tmp must sit beside the binary with the .swap. prefix: %q", tmp)
		}
		if seen[tmp] {
			t.Fatalf("duplicate tmp name generated: %q", tmp)
		}
		seen[tmp] = true
	}
	// The legacy fixed name must never be produced.
	if uniqueSwapTmp("/dir/artex") == "/dir/artex.swap" {
		t.Fatal("the fixed .swap name must not be generated anymore")
	}
}
