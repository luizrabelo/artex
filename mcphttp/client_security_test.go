package mcphttp

import (
	"context"
	"strings"
	"testing"
)

// Credential headers must be refused when insecure=true would send them over
// unverified TLS — before any network activity.
func TestInsecureCredentialHeaders(t *testing.T) {
	bad := insecureCredentialHeaders(map[string]string{
		"authorization": "Bearer x", // case-insensitive
		"X-API-KEY":     "k",
		"X-Custom":      "fine",
	})
	if len(bad) != 2 || bad[0] != "Authorization" || bad[1] != "X-API-Key" {
		t.Fatalf("bad = %v, want [Authorization X-API-Key]", bad)
	}
	if got := insecureCredentialHeaders(map[string]string{"X-Custom": "v"}); len(got) != 0 {
		t.Fatalf("non-credential headers flagged: %v", got)
	}
}

func TestNewRefusesCredentialsWithInsecure(t *testing.T) {
	_, err := New(context.Background(), "srv", "http://127.0.0.1:1/mcp",
		map[string]string{"Authorization": "Bearer secret"}, true)
	if err == nil || !strings.Contains(err.Error(), "refusing to send credential headers") {
		t.Fatalf("expected credential refusal before dialing, got: %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error must not echo the credential value: %v", err)
	}
}

func TestNewSSERefusesCredentialsWithInsecure(t *testing.T) {
	_, err := NewSSE(context.Background(), "srv", "http://127.0.0.1:1/sse",
		map[string]string{"X-API-Key": "k"}, true)
	if err == nil || !strings.Contains(err.Error(), "refusing to send credential headers") {
		t.Fatalf("expected credential refusal before dialing, got: %v", err)
	}
}

// Without insecure, credential headers are fine — the failure (if any) is a
// plain connection error, never the refusal.
func TestNewAllowsCredentialsWhenVerified(t *testing.T) {
	_, err := New(context.Background(), "srv", "http://127.0.0.1:1/mcp",
		map[string]string{"Authorization": "Bearer secret"}, false)
	if err != nil && strings.Contains(err.Error(), "refusing to send credential headers") {
		t.Fatalf("verified TLS must not trigger the refusal: %v", err)
	}
}
