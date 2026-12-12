package selfupdate

import (
	"strings"
	"testing"
)

func TestSmokeTestEnvScrub(t *testing.T) {
	t.Setenv("PATH", "/usr/bin")
	t.Setenv("HOME", "/home/op")
	t.Setenv("ANTHROPIC_API_KEY", "sk-secret")
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@h/db")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")

	env := smokeTestEnv()
	joined := "\n" + strings.Join(env, "\n") + "\n"

	for _, want := range []string{"\nPATH=/usr/bin\n", "\nHOME=/home/op\n", "\n" + smokeEnv + "=1\n"} {
		if !strings.Contains(joined, want) {
			t.Errorf("smoke env missing %q (got %v)", want, env)
		}
	}
	for _, bad := range []string{"ANTHROPIC_API_KEY", "ARTEX_PG_DSN", "LD_PRELOAD", "sk-secret"} {
		if strings.Contains(joined, bad) {
			t.Errorf("smoke env leaks %q (got %v)", bad, env)
		}
	}
}
