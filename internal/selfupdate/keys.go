// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"fmt"
	"strings"
)

//go:embed release-key.pub
var embeddedPub []byte

// ReleasePublicKey is the Ed25519 public key the agent uses to verify
// release signatures. It is compiled in via go:embed. It is the
// public half of the key made by `hack/sign-release keygen` (see
// docs/releasing.md).
func ReleasePublicKey() ed25519.PublicKey {
	return parsePub(strings.TrimSpace(string(embeddedPub)))
}

func parsePub(s string) ed25519.PublicKey {
	raw, err := base64.StdEncoding.DecodeString(sample(s))
	if err != nil {
		return nil
	}
	return ed25519.PublicKey(raw)
}

// sample trims any surrounding prose for robustness (the embedded file is
// a single line, but a stray blank line must not break parsing).
func sample(s string) string {
	// take the last non-empty line
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(lines[i]); t != "" {
			return t
		}
	}
	return ""
}

// SigningInputBytes returns the exact ASCII bytes that a release
// signature must be computed over (guide §18.1): the Ed25519 signature by
// the release key of:
//
//	scagent-release-v1\n<version>\n<sha256 hex>
//
// The lowest line is the lowercase hex of the tarball's SHA-256; the
// signature therefore binds the exact artifact the CP names.
func SigningInputBytes(version, sha256Hex string) []byte {
	return []byte(fmt.Sprintf("scagent-release-v1\n%s\n%s", version, sha256Hex))
}

// VerifyReleaseSignature verifies that signature (base64 of the Ed25519
// signature bytes) over SigningInputBytes(version, sha256Hex) is valid
// for any of the given public keys. The compiled-in embedded key is
// appended by the caller when applicable (handlers call VerifyRelease).
func VerifyReleaseSignature(pubs []ed25519.PublicKey, version, sha256Hex, signatureB64 string) error {
	if signatureB64 == "" {
		return fmt.Errorf("selfupdate: empty signature")
	}
	raw, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("selfupdate: bad signature encoding: %w", err)
	}
	msg := SigningInputBytes(version, sha256Hex)
	for _, pub := range pubs {
		if pub != nil && ed25519.Verify(pub, msg, raw) {
			return nil
		}
	}
	return fmt.Errorf("selfupdate: signature does not verify")
}
