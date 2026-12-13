package selfupdate

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// backupMetaRetention bounds how long a recorded backup stays eligible for
// MANUAL rollback. The backup is one generation deep by construction; without
// an expiry, manual rollback would resurrect a superseded (possibly
// vulnerable) binary indefinitely, long after the update settled.
const backupMetaRetention = 7 * 24 * time.Hour

// minRollbackVersion is the security floor for manual rollback: the oldest
// version a rollback may restore. Bump it in every release that patches a
// vulnerability a downgrade would re-expose. Empty disables the floor (the
// retention window and the integrity check still apply).
const minRollbackVersion = ""

// backupMeta is the provenance sidecar recorded next to the backup binary
// (artex.old.meta.json): which version the backup is, its SHA-256 as written
// by the swap, and when the swap happened. Manual rollback trusts the backup
// only when this record exists, matches the file, sits inside the retention
// window, names a comparable release version, and is not below the floor.
type backupMeta struct {
	Version     string `json:"version"`      // version of the binary stored at p.Old
	SHA256      string `json:"sha256"`       // hex digest of p.Old at swap time
	InstalledAt int64  `json:"installed_at"` // unix seconds when the backup was written
}

func oldMetaPath(p Paths) string { return p.Old + ".meta.json" }

// writeOldMeta records provenance for the backup currently at p.Old: the
// version it represents and its digest as written right now.
func writeOldMeta(p Paths, version string) error {
	sum, err := fileSHA256(p.Old)
	if err != nil {
		return fmt.Errorf("hash backup: %w", err)
	}
	b, err := json.Marshal(backupMeta{Version: version, SHA256: sum, InstalledAt: time.Now().Unix()})
	if err != nil {
		return err
	}
	if err := os.WriteFile(oldMetaPath(p), b, 0o644); err != nil {
		return fmt.Errorf("write backup record: %w", err)
	}
	return nil
}

// readOldMeta loads and structurally validates the provenance sidecar. Any
// problem (missing, corrupt, incomplete) is reported as "no trustworthy
// record": an unrecorded backup must not be resurrected — reinstalling a
// signed release is the supported path back.
func readOldMeta(p Paths) (backupMeta, error) {
	const hint = "reinstall a signed release instead of resurrecting an old binary"
	b, err := os.ReadFile(oldMetaPath(p))
	if err != nil {
		return backupMeta{}, fmt.Errorf("no trustworthy record of the rollback backup (%s); %s", oldMetaPath(p), hint)
	}
	var m backupMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return backupMeta{}, fmt.Errorf("corrupt rollback backup record (%s); %s", oldMetaPath(p), hint)
	}
	if m.Version == "" || m.SHA256 == "" || m.InstalledAt == 0 {
		return backupMeta{}, fmt.Errorf("incomplete rollback backup record (%s); %s", oldMetaPath(p), hint)
	}
	return m, nil
}

func (m backupMeta) expired(now time.Time) bool {
	return time.Unix(m.InstalledAt, 0).Add(backupMetaRetention).Before(now)
}

func (m backupMeta) checkEligible(p Paths, now time.Time) error {
	return m.checkAgainst(p, now, minRollbackVersion)
}

// checkAgainst is the manual-rollback provenance gate: comparable version,
// not below the security floor, inside the retention window, and the backup
// file still hashing to the recorded digest.
func (m backupMeta) checkAgainst(p Paths, now time.Time, floor string) error {
	if _, comparable := parseVersion(m.Version); !comparable {
		return fmt.Errorf("backup version %q is not a comparable release version; refusing to roll back", m.Version)
	}
	if floor != "" {
		if cmp, comparable := CompareVersions(m.Version, floor); !comparable || cmp < 0 {
			return fmt.Errorf("backup version %s is below the minimum supported rollback version %s; reinstall a signed release instead", m.Version, floor)
		}
	}
	if m.expired(now) {
		return fmt.Errorf("rollback backup %s (recorded %s) is older than the %s retention window; reinstall a signed release instead",
			m.Version, time.Unix(m.InstalledAt, 0).UTC().Format(time.RFC3339), backupMetaRetention)
	}
	sum, err := fileSHA256(p.Old)
	if err != nil {
		return fmt.Errorf("hash rollback backup: %w", err)
	}
	if !strings.EqualFold(sum, m.SHA256) {
		return fmt.Errorf("rollback backup failed its integrity check (the file at %s no longer matches its recorded SHA-256); refusing to roll back", p.Old)
	}
	return nil
}

// BackupInfo reports the version of the currently eligible manual-rollback
// backup (for the update check/UI). ok=false means no manual rollback is
// available right now: the backup, its record, or its window is gone. The
// digest itself is re-verified by Rollback under the update lock.
func BackupInfo() (string, bool) {
	p, err := ResolvePaths()
	if err != nil {
		return "", false
	}
	return backupInfoFor(p, time.Now())
}

func backupInfoFor(p Paths, now time.Time) (string, bool) {
	if _, err := os.Stat(p.Old); err != nil {
		return "", false
	}
	m, err := readOldMeta(p)
	if err != nil || m.expired(now) {
		return "", false
	}
	if _, comparable := parseVersion(m.Version); !comparable {
		return "", false
	}
	return m.Version, true
}
