package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Static lock on the fail-closed default: changing defaultJudgeFailAction
// back to "allow" must be a deliberate, reviewed decision.
func TestDefaultJudgeFailActionIsDeny(t *testing.T) {
	if defaultJudgeFailAction != "deny" {
		t.Fatalf("defaultJudgeFailAction = %q, want deny (fail-closed)", defaultJudgeFailAction)
	}
}

// Regression (judge-failaction-default-allow-on-error): with the judge
// enabled and NO llm_judge_fail_action configured, a reviewer failure must
// DENY — never silently allow. An explicit operator setting still wins.
func TestJudgeFailureDefaultsToDeny(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	// Isolate + restore the two settings this test drives.
	prevEnabled, hadEnabled, _ := pg.GetSetting(settingJudgeEnabled)
	prevFail, hadFail, _ := pg.GetSetting(settingJudgeFailAction)
	t.Cleanup(func() {
		restore := func(key, val string, had bool) {
			if had {
				_ = pg.SetSetting(key, val)
			} else {
				_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key=$1`, key)
			}
		}
		restore(settingJudgeEnabled, prevEnabled, hadEnabled)
		restore(settingJudgeFailAction, prevFail, hadFail)
	})
	if err := pg.SetSetting(settingJudgeEnabled, "true"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key=$1`, settingJudgeFailAction); err != nil {
		t.Fatal(err)
	}

	i := New(pg)
	i.SetReviewer(func(_ context.Context, _ int64, _ string, _ ReviewInput) (Decision, error) {
		return Decision{}, errors.New("provider unavailable")
	})
	args := json.RawMessage(`{"command":"systemctl stop nginx"}`)

	dec, handled := i.Judge(context.Background(), "Bash", args)
	if !handled || dec.Action != "deny" {
		t.Fatalf("unset fail_action + reviewer error: handled=%v action=%q, want deny", handled, dec.Action)
	}

	// Explicit operator choice is honored.
	if err := pg.SetSetting(settingJudgeFailAction, "allow"); err != nil {
		t.Fatal(err)
	}
	dec, handled = i.Judge(context.Background(), "Bash", args)
	if !handled || dec.Action != "allow" {
		t.Fatalf("explicit fail_action=allow: handled=%v action=%q, want allow", handled, dec.Action)
	}
}
