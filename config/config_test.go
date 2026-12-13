package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x?sslmode=require")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x?sslmode=require" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn?sslmode=require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn?sslmode=require" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestPostgresDSNRejectsPlaintextForRemoteHosts(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_ALLOW_PLAINTEXT", "")

	cases := []struct {
		name    string
		dsn     string
		wantErr bool
		wantDSN string
	}{
		{name: "remote URL disable", dsn: "postgres://u:s3cr3t@db.example.com:5432/artex?sslmode=disable", wantErr: true},
		{name: "remote URL missing sslmode", dsn: "postgres://u:s3cr3t@db.example.com:5432/artex", wantErr: true},
		{name: "remote URL prefer", dsn: "postgres://u:s3cr3t@db.example.com:5432/artex?sslmode=prefer", wantErr: true},
		{name: "remote keyword disable", dsn: "host=db.example.com port=5432 user=u password=s3cr3t dbname=artex sslmode=disable", wantErr: true},
		{name: "remote keyword quoted disable", dsn: "host=db.example.com port=5432 user=u password='s3cr3t' dbname=artex sslmode='disable'", wantErr: true},
		{name: "remote verify-full", dsn: "postgres://u:s3cr3t@db.example.com:5432/artex?sslmode=verify-full", wantDSN: "postgres://u:s3cr3t@db.example.com:5432/artex?sslmode=verify-full"},
		{name: "loopback disable", dsn: "postgres://u:s3cr3t@127.0.0.1:5432/artex?sslmode=disable", wantDSN: "postgres://u:s3cr3t@127.0.0.1:5432/artex?sslmode=disable"},
		{name: "localhost disable", dsn: "postgres://u:s3cr3t@localhost:5432/artex?sslmode=disable", wantDSN: "postgres://u:s3cr3t@localhost:5432/artex?sslmode=disable"},
		{name: "ipv6 loopback disable", dsn: "postgres://u:s3cr3t@[::1]:5432/artex?sslmode=disable", wantDSN: "postgres://u:s3cr3t@[::1]:5432/artex?sslmode=disable"},
		{name: "unix socket disable", dsn: "postgres://u:s3cr3t@/artex?host=/var/run/postgresql&sslmode=disable", wantDSN: "postgres://u:s3cr3t@/artex?host=/var/run/postgresql&sslmode=disable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_PG_DSN", tc.dsn)
			t.Setenv("ARTEX_PG_ALLOW_PLAINTEXT", "")
			got, _, err := PostgresDSN()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected TLS validation error, got DSN %q", got)
				}
				if got != "" {
					t.Fatalf("DSN must be withheld on validation error, got %q", got)
				}
				if strings.Contains(err.Error(), "s3cr3t") {
					t.Fatalf("error leaked DSN password: %v", err)
				}
				return
			}
			if err != nil || got != tc.wantDSN {
				t.Fatalf("got %q err %v, want %q", got, err, tc.wantDSN)
			}
		})
	}

	// Explicit acknowledgement is the only way to keep plaintext on a trusted
	// private network (used by the unpublished Compose PostgreSQL service).
	t.Run("remote disable with explicit opt-in", func(t *testing.T) {
		dsn := "postgres://u:s3cr3t@db.example.com:5432/artex?sslmode=disable"
		t.Setenv("ARTEX_PG_DSN", dsn)
		t.Setenv("ARTEX_PG_ALLOW_PLAINTEXT", "1")
		if got, _, err := PostgresDSN(); err != nil || got != dsn {
			t.Fatalf("opt-in DSN got %q err %v", got, err)
		}
	})
}

func TestPostgresDSNFieldDefaultsAndExplicitDisable(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_PG_ALLOW_PLAINTEXT", "")

	// No sslmode in fields: remote targets default to require, loopback to disable.
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"host":"db.example.com","user":"u","password":"s3cr3t","dbname":"artex"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _, err := PostgresDSN()
	if err != nil || got != "postgres://u:s3cr3t@db.example.com:5432/artex?sslmode=require" {
		t.Fatalf("remote default got %q err %v", got, err)
	}

	if err := os.WriteFile(cfgPath, []byte(`{"database":{"host":"127.0.0.1","user":"u","password":"s3cr3t","dbname":"artex"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _, err = PostgresDSN()
	if err != nil || got != "postgres://u:s3cr3t@127.0.0.1:5432/artex?sslmode=disable" {
		t.Fatalf("loopback default got %q err %v", got, err)
	}

	// An explicit disable for a remote host remains an actionable startup error.
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"host":"db.example.com","user":"u","password":"s3cr3t","dbname":"artex","sslmode":"disable"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _, err = PostgresDSN()
	if err == nil || got != "" || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("remote explicit disable got %q err %v", got, err)
	}
}
