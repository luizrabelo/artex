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

// The pinned maintainer key must decode to a well-formed Ed25519 public key.
// (The transition phase this used to assert — empty pin, warn-and-proceed —
// ended when the key was pinned; a malformed pin here would fail every
// update closed, so the decode is pinned down by test instead.)
func TestPinnedReleaseKey(t *testing.T) {
	pub, err := pinnedReleaseKey()
	if err != nil {
		t.Fatalf("pinned key must decode: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("pinned key length = %d, want %d", len(pub), ed25519.PublicKeySize)
	}
}
