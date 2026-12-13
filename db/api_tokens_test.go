package db

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAPITokenInput(t *testing.T) {
	in, err := NormalizeAPITokenInput(APITokenInput{
		Name:       "  CI   runner ",
		Scopes:     []string{"read", "read", "task:create"},
		CompanyIDs: []int64{3, 1, 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.Name != "CI runner" || !reflect.DeepEqual(in.Scopes, []string{"read", "task:create"}) ||
		!reflect.DeepEqual(in.CompanyIDs, []int64{1, 3}) {
		t.Fatalf("normalized = %+v", in)
	}

	bad := []APITokenInput{
		{Name: "", Scopes: []string{"read"}},
		{Name: strings.Repeat("x", MaxAPITokenNameRunes+1), Scopes: []string{"read"}},
		{Name: "x"},
		{Name: "x", Scopes: []string{"root"}},
		{Name: "x", Scopes: []string{"read"}, CompanyIDs: []int64{0}},
		{Name: "x", Scopes: []string{"read"}, ExpiresAt: ptrTime(time.Now().Add(-time.Hour))},
	}
	for i, in := range bad {
		if _, err := NormalizeAPITokenInput(in); !errors.Is(err, ErrAPITokenInvalid) {
			t.Errorf("case %d: err = %v, want ErrAPITokenInvalid", i, err)
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestAPITokenHashAndPlaintext(t *testing.T) {
	p1, err := NewAPITokenPlaintext()
	if err != nil {
		t.Fatal(err)
	}
	p2, err := NewAPITokenPlaintext()
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 || !strings.HasPrefix(p1, APITokenPrefix) {
		t.Fatalf("plaintexts = %q %q", p1, p2)
	}
	if len(p1) != len(APITokenPrefix)+64 {
		t.Fatalf("plaintext len = %d, want prefix + 64 hex chars", len(p1))
	}
	if HashAPIToken(p1) == HashAPIToken(p2) || HashAPIToken(p1) == p1 {
		t.Fatal("hash must differ per token and from plaintext")
	}
}

func TestAPITokenUsableAndScopes(t *testing.T) {
	now := time.Now()
	tok := &APIToken{Scopes: []string{APIScopeRead}}
	if !tok.Usable(now) || !tok.HasScope(APIScopeRead) || tok.HasScope(APIScopeTaskCreate) {
		t.Fatalf("usable/scopes wrong: %+v", tok)
	}
	revoked := now
	tok.RevokedAt = &revoked
	if tok.Usable(now) {
		t.Fatal("revoked token must be unusable")
	}
	tok.RevokedAt = nil
	past := now.Add(-time.Hour)
	tok.ExpiresAt = &past
	if tok.Usable(now) {
		t.Fatal("expired token must be unusable")
	}
	var nilTok *APIToken
	if nilTok.Usable(now) || nilTok.HasScope(APIScopeRead) {
		t.Fatal("nil token must reject everything")
	}
	for _, s := range []string{APIScopeRead, APIScopeTaskCreate, APIScopeTaskControl, APIScopeAssetsWrite, APIScopeFindingsWrite} {
		if !ValidAPIScope(s) {
			t.Errorf("scope %q should be valid", s)
		}
	}
	if ValidAPIScope("admin") {
		t.Error("unknown scope must be invalid")
	}
}
