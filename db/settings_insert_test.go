package db

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

// InsertSettingIfAbsent protects auth.password_hash: a caller's GetSetting check can fail
// because of a database error or race with a concurrent request (bcrypt takes tens of milliseconds),
// so the "set only once" guarantee must come from the primary-key constraint, not an application if.
func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	// Use a test-only key; never touch a real development auth.password_hash.
	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first insert should return inserted=true")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("existing key should return inserted=false")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("value was overwritten with %q; expected %q", got, "first")
	}
}

func TestDeleteExpiredSettingsByPrefix(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	prefix := fmt.Sprintf("test.revoked.%d.", time.Now().UnixNano())
	expired := prefix + "expired"
	live := prefix + "live"
	nonNumeric := prefix + "other"
	defer func() {
		_ = d.DeleteSetting(expired)
		_ = d.DeleteSetting(live)
		_ = d.DeleteSetting(nonNumeric)
	}()

	now := time.Now().Unix()
	for key, value := range map[string]string{
		expired:    strconv.FormatInt(now-10, 10),
		live:       strconv.FormatInt(now+3600, 10),
		nonNumeric: "not-a-timestamp",
	} {
		if err := d.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := d.DeleteExpiredSettingsByPrefix(prefix, now)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("deleted=%d, want 1 expired numeric row", deleted)
	}
	if _, ok, err := d.GetSetting(expired); err != nil || ok {
		t.Fatalf("expired row still present: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.GetSetting(live); err != nil || !ok {
		t.Fatalf("live row was deleted: ok=%v err=%v", ok, err)
	}
	if _, ok, err := d.GetSetting(nonNumeric); err != nil || !ok {
		t.Fatalf("non-numeric row under prefix was deleted: ok=%v err=%v", ok, err)
	}
}
