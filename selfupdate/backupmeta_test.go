package selfupdate

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// writeFakeOld places a plain file at p.Old (content is opaque to the
// provenance checks, which only hash it).
func writeFakeOld(t *testing.T, p Paths, content string) {
	t.Helper()
	if err := os.WriteFile(p.Old, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func rewriteOldMetaInstalledAt(t *testing.T, p Paths, at time.Time) {
	t.Helper()
	m, err := readOldMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	m.InstalledAt = at.Unix()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldMetaPath(p), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBackupMetaRoundTripAndEligibility(t *testing.T) {
	p := testPaths(t)
	writeFakeOld(t, p, "v1-binary-bytes")
	if err := writeOldMeta(p, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	m, err := readOldMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "v1.2.3" || m.InstalledAt == 0 {
		t.Fatalf("unexpected record: %+v", m)
	}
	if err := m.checkEligible(p, time.Now()); err != nil {
		t.Fatalf("fresh recorded backup must be eligible: %v", err)
	}
	if v, ok := backupInfoFor(p, time.Now()); !ok || v != "v1.2.3" {
		t.Fatalf("backupInfoFor = %q, %v; want v1.2.3, true", v, ok)
	}
}

// A backup with no provenance record (pre-sidecar installs, hand-placed
// binaries) must never be trusted for manual rollback.
func TestBackupMetaMissingRecordRefused(t *testing.T) {
	p := testPaths(t)
	writeFakeOld(t, p, "mystery-binary")
	if _, err := readOldMeta(p); err == nil {
		t.Fatal("missing record must be refused")
	}
	if _, ok := backupInfoFor(p, time.Now()); ok {
		t.Fatal("unrecorded backup must not report eligible")
	}
	// Corrupt record is refused the same way.
	if err := os.WriteFile(oldMetaPath(p), []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readOldMeta(p); err == nil {
		t.Fatal("corrupt record must be refused")
	}
	if err := os.WriteFile(oldMetaPath(p), []byte(`{"version":"v1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readOldMeta(p); err == nil {
		t.Fatal("incomplete record must be refused")
	}
}

// If the backup file changes after the record was written, the digest check
// refuses the rollback.
func TestBackupMetaTamperedFileRefused(t *testing.T) {
	p := testPaths(t)
	writeFakeOld(t, p, "honest-v1")
	if err := writeOldMeta(p, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	writeFakeOld(t, p, "swapped-bytes")
	m, err := readOldMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	err = m.checkEligible(p, time.Now())
	if err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("tampered backup must fail integrity: %v", err)
	}
}

// A backup recorded outside the retention window has expired: manual
// rollback is refused (and the UI hides the button via backupInfoFor).
func TestBackupMetaExpiredRefused(t *testing.T) {
	p := testPaths(t)
	writeFakeOld(t, p, "old-v1")
	if err := writeOldMeta(p, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	rewriteOldMetaInstalledAt(t, p, time.Now().Add(-backupMetaRetention-time.Hour))
	m, err := readOldMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.checkEligible(p, time.Now()); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("expired backup must be refused with the retention reason: %v", err)
	}
	if _, ok := backupInfoFor(p, time.Now()); ok {
		t.Fatal("expired backup must not report eligible")
	}
}

// A backup whose recorded version is not a comparable release version (dev
// build, free text) has no trustworthy provenance of what it is.
func TestBackupMetaUncomparableVersionRefused(t *testing.T) {
	p := testPaths(t)
	writeFakeOld(t, p, "dev-bytes")
	if err := writeOldMeta(p, "dev"); err != nil {
		t.Fatal(err)
	}
	m, err := readOldMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.checkEligible(p, time.Now()); err == nil {
		t.Fatal("uncomparable backup version must be refused")
	}
	if _, ok := backupInfoFor(p, time.Now()); ok {
		t.Fatal("uncomparable backup must not report eligible")
	}
}

// The security floor: a backup below the configured minimum is refused even
// when fresh and intact.
func TestBackupMetaFloorEnforced(t *testing.T) {
	p := testPaths(t)
	writeFakeOld(t, p, "v1-bytes")
	if err := writeOldMeta(p, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	m, err := readOldMeta(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.checkAgainst(p, time.Now(), "v1.5.0"); err == nil || !strings.Contains(err.Error(), "below the minimum") {
		t.Fatalf("backup below the floor must be refused: %v", err)
	}
	if err := m.checkAgainst(p, time.Now(), "v1.0.0"); err != nil {
		t.Fatalf("backup at/above the floor must pass: %v", err)
	}
	if err := m.checkAgainst(p, time.Now(), ""); err != nil {
		t.Fatalf("empty floor must not refuse: %v", err)
	}
}
