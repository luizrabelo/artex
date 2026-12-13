package selfupdate

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// swapLockName is the lockfile serializing every mutating update operation
// (Stage, Bootstrap swap/rollback, manual Rollback) across PROCESSES sharing
// one executable directory. The HTTP update slot (server.updateHub) already
// serializes apply against rollback inside one process; this file is the
// cross-process half of the same guarantee — without it, a second artex
// instance (or a supervisor-driven restart overlapping a manual rollback)
// could rename artex/.new/.old underneath an in-flight operation and lose
// the staged binary or the newest backup.
const swapLockName = ".artex-update.lock"

// swapLockStaleAfter bounds how long a lock left behind by a killed process
// blocks updates. A legitimate holder never approaches it (Stage downloads
// are the only long holders, and the operator can always remove the file
// manually — the error message says so).
const swapLockStaleAfter = 30 * time.Minute

// acquireSwapLock claims the update lock for p's directory and returns the
// release function. Acquisition is non-blocking (O_CREATE|O_EXCL): if another
// operation holds it, the caller gets an actionable error instead of racing
// renames. A lock older than swapLockStaleAfter is treated as abandoned by a
// crashed holder and stolen (logged) so one kill -9 cannot wedge updates
// forever. Release only removes the file when it still carries our token, so
// a stolen-then-reacquired lock is never deleted from under its new holder.
func acquireSwapLock(p Paths) (func(), error) {
	lockPath := filepath.Join(p.Dir, swapLockName)
	token := fmt.Sprintf("pid=%d since=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			if _, werr := f.WriteString(token); werr != nil {
				_ = f.Close()
				_ = os.Remove(lockPath)
				return nil, fmt.Errorf("write update lock: %w", werr)
			}
			if cerr := f.Close(); cerr != nil {
				_ = os.Remove(lockPath)
				return nil, fmt.Errorf("close update lock: %w", cerr)
			}
			return func() {
				if raw, rerr := os.ReadFile(lockPath); rerr == nil && string(raw) == token {
					_ = os.Remove(lockPath)
				}
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("create update lock %s: %w", lockPath, err)
		}
		if attempt == 0 && stealStaleSwapLock(lockPath) {
			continue
		}
		return nil, fmt.Errorf("another update operation is in progress (lock file %s: %s); if no update is running, remove it manually", lockPath, swapLockHolder(lockPath))
	}
	return nil, fmt.Errorf("another update operation is in progress (lock file %s)", lockPath)
}

// stealStaleSwapLock removes the lock file when its recorded start time is
// older than swapLockStaleAfter. Unreadable/unparseable locks are never
// stolen: an unparseable file means something else owns the name, and fail-
// ing closed with a manual-removal hint is recoverable by the operator.
func stealStaleSwapLock(lockPath string) bool {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return false
	}
	since, ok := parseSwapLockSince(string(raw))
	if !ok {
		return false
	}
	if time.Since(since) <= swapLockStaleAfter {
		return false
	}
	if err := os.Remove(lockPath); err != nil {
		return false
	}
	log.Printf("[update] removed stale update lock %s (held since %s)", lockPath, since.Format(time.RFC3339Nano))
	return true
}

// parseSwapLockSince extracts the since= timestamp the holder recorded.
func parseSwapLockSince(content string) (time.Time, bool) {
	for _, field := range strings.Fields(content) {
		if v, ok := strings.CutPrefix(field, "since="); ok {
			t, err := time.Parse(time.RFC3339Nano, v)
			return t, err == nil
		}
	}
	return time.Time{}, false
}

// swapLockHolder renders a short human description of the current lock holder
// for error messages ("pid=1234 since=..."), or "unreadable" when unknown.
func swapLockHolder(lockPath string) string {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return "unreadable"
	}
	if s := strings.TrimSpace(string(raw)); s != "" {
		return s
	}
	return "unreadable"
}
