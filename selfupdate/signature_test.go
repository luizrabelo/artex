package selfupdate

import (
	"crypto/ed25519"
	"testing"
)

// The signature is over the manifest's exact bytes; any tampering (the
// same-channel compromise this defends against) must fail verification.
func TestCheckSumsSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	sums := []byte("abc123  artex-1.0.0-linux-amd64.zip\n")
	sig := ed25519.Sign(priv, sums)

	if err := checkSumsSignature(pub, sums, sig); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}
	if err := checkSumsSignature(pub, []byte("def456  artex-1.0.0-linux-amd64.zip\n"), sig); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	if err := checkSumsSignature(otherPub, sums, sig); err == nil {
		t.Fatal("signature under a different key accepted")
	}
	if err := checkSumsSignature(pub, sums, nil); err == nil {
		t.Fatal("empty signature accepted")
	}
	if err := checkSumsSignature(pub, sums, sig); err != nil {
		t.Fatalf("repeat verification must be stable: %v", err)
	}
}

// During transition the pin is empty: no key, no error, caller warns.
func TestPinnedReleaseKeyTransition(t *testing.T) {
	pub, err := pinnedReleaseKey()
	if err != nil {
		t.Fatalf("empty pin must not error: %v", err)
	}
	if pub != nil {
		t.Fatalf("expected nil key during transition, got %x", pub)
	}
}
