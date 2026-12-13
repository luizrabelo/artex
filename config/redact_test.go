package config

import (
	"strings"
	"testing"
)

func TestRedactNeverLeaksPasswordOnParseError(t *testing.T) {
	cases := []string{
		// malformed URL (space in host) with credentials in the authority
		"postgres://user:s3cr3t@ho st:5432/db",
		// keyword/value DSN form
		"host=db.local port=5432 user=artex password=s3cr3t dbname=artex",
		// URL query form
		"postgres://user@db.local:5432/artex?password=s3cr3t&sslmode=require",
	}
	for _, dsn := range cases {
		got := Redact(dsn)
		if strings.Contains(got, "s3cr3t") {
			t.Fatalf("Redact leaked password: %q -> %q", dsn, got)
		}
		if !strings.Contains(got, "****") {
			t.Fatalf("Redact did not mask: %q -> %q", dsn, got)
		}
	}
}

func TestRedactWellFormedURL(t *testing.T) {
	got := Redact("postgres://artex:s3cr3t@db.local:5432/artex?sslmode=require")
	if strings.Contains(got, "s3cr3t") || !strings.Contains(got, "****") {
		t.Fatalf("unexpected redaction: %q", got)
	}
}
