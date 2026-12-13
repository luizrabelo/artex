package selfupdate

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
)

// Release authenticity: the SHA256SUMS manifest is signed with the
// maintainer's Ed25519 release key, and the signature (asset SHA256SUMS.sig,
// detached, over the manifest's exact bytes) is verified against a public
// key pinned in the binary BEFORE any hash from the manifest is trusted.
// Without this, whoever compromises the release channel can publish a
// malicious zip with a matching manifest and the hash check passes —
// integrity without authenticity (audit finding
// h-update-unsigned-sha256sums-same-channel-release-compromise).
//
// Rollout (deliberate, two phases):
//  1. Transition (current): releasePublicKeyHex is empty. Releases are not
//     signed yet, so verification logs a loud warning and proceeds —
//     existing behavior preserved. CI already contains the signing step
//     (release.yml), active once the maintainer configures the key secret.
//  2. Pinned: the maintainer generates an Ed25519 keypair (private key held
//     ONLY as the CI secret ARTEX_RELEASE_ED25519_KEY, never committed),
//     pins the public key hex below in a follow-up change, and every source
//     release from then on ships SHA256SUMS.sig. From that moment the check
//     fails closed: a missing or invalid signature refuses the update.
//
// Key rotation: pin the NEW public key in a release signed by the CURRENT
// key (one overlap release), then switch the CI secret to the new private
// key. Revocation of a compromised key follows the same path — the pin in
// the last good release is the trust anchor, which is why the private key
// must live outside the release channel it signs for.
const (
	sumsSigAsset = "SHA256SUMS.sig"

	// releasePublicKeyHex is the pinned Ed25519 public key (32 bytes, hex)
	// for release manifest signatures. EMPTY during the transition phase
	// described above.
	releasePublicKeyHex = ""
)

// maxSigSize caps the downloaded detached signature (an Ed25519 signature is
// 64 bytes; anything larger is malformed or hostile).
const maxSigSize = 64 << 10

// pinnedReleaseKey decodes the pinned public key. A nil key with nil error
// means "not pinned yet" (transition phase). A malformed pin is a hard
// error: refusing to update beats silently downgrading to unverified.
func pinnedReleaseKey() (ed25519.PublicKey, error) {
	hexKey := strings.TrimSpace(releasePublicKeyHex)
	if hexKey == "" {
		return nil, nil
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("pinned release key is not valid hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pinned release key has length %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// checkSumsSignature verifies sig over sumsRaw with pub. Pure; the caller
// decides policy for absent keys.
func checkSumsSignature(pub ed25519.PublicKey, sumsRaw, sig []byte) error {
	if len(sig) == 0 {
		return fmt.Errorf("release %s signature is empty; refusing unverified update", sumsSigAsset)
	}
	if !ed25519.Verify(pub, sumsRaw, sig) {
		return fmt.Errorf("release %s signature does not match the pinned maintainer key; refusing update (manifest may have been tampered with)", sumsAsset)
	}
	return nil
}

// verifySumsSignature enforces the pinned-key policy for a downloaded
// manifest: once a key is pinned, a missing or invalid signature refuses
// the update (fail closed); during transition it warns loudly and proceeds.
func verifySumsSignature(ctx context.Context, c *http.Client, rel *Release, sumsRaw []byte) error {
	pub, err := pinnedReleaseKey()
	if err != nil {
		return err
	}
	if pub == nil {
		log.Printf("[update] WARNING: no release signing key is pinned in this binary yet; accepting %s on channel trust only (integrity, not authenticity)", sumsAsset)
		return nil
	}
	asset, ok := rel.FindAsset(sumsSigAsset)
	if !ok {
		return fmt.Errorf("release does not include %s; refusing unverified update (a signing key is pinned)", sumsSigAsset)
	}
	body, err := get(ctx, c, asset.URL)
	if err != nil {
		return fmt.Errorf("download %s: %w", sumsSigAsset, err)
	}
	defer body.Close()
	sig, err := io.ReadAll(io.LimitReader(body, maxSigSize+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", sumsSigAsset, err)
	}
	if len(sig) > maxSigSize {
		return fmt.Errorf("%s exceeds the %d-byte limit; refusing", sumsSigAsset, maxSigSize)
	}
	return checkSumsSignature(pub, sumsRaw, sig)
}
