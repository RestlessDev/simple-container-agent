// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// ErrPartMismatch is returned by VerifyParts when a manifest part's actual
// size or sha256 differs from what the manifest claims.
type ErrPartMismatch struct{ Name string }

func (e ErrPartMismatch) Error() string {
	return "archive: part mismatch: " + e.Name
}

// ErrManifestMAC is returned by VerifyManifestMAC when the computed MAC
// does not match the manifest's mac field (tampering, bad data key, or a
// modified non-recipient field).
var ErrManifestMAC = errors.New("archive: manifest mac mismatch")

// ComputeManifestMAC returns the base64url (no padding) HMAC-SHA256 over
// the manifest's canonical JSON with mac and recipients removed
// (guide §16.2). The key is derived from the data key.
func ComputeManifestMAC(m *apitypes.Manifest, dk DataKey) (string, error) {
	canon, err := m.MACBytes()
	if err != nil {
		return "", fmt.Errorf("archive: canonical manifest: %w", err)
	}
	macKey := ManifestMACKey(dk)
	mac := hmac.New(sha256.New, macKey[:])
	if _, err := mac.Write(canon); err != nil {
		return "", fmt.Errorf("archive: hmac: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyManifestMAC checks that computing the MAC over m with dk equals
// m.MAC. Constant-time comparison. An empty mac field or a mismatch is
// ErrManifestMAC.
func VerifyManifestMAC(m *apitypes.Manifest, dk DataKey) error {
	want, err := ComputeManifestMAC(m, dk)
	if err != nil {
		return err
	}
	got, err := base64.RawURLEncoding.DecodeString(m.MAC)
	if err != nil {
		return ErrManifestMAC
	}
	wantRaw, err := base64.RawURLEncoding.DecodeString(want)
	if err != nil {
		return ErrManifestMAC
	}
	if !hmac.Equal(got, wantRaw) {
		return ErrManifestMAC
	}
	return nil
}

// AddRecipient appends a wrapped data key for r to the manifest's
// recipients and changes nothing else; the mac stays valid because
// recipients is excluded from it (guide §16.2 recipient rotation).
func AddRecipient(m *apitypes.Manifest, dk DataKey, r Recipient, rnd io.Reader) error {
	w, err := WrapDataKey(dk, r, m.DeploymentID, m.BackupID, rnd)
	if err != nil {
		return fmt.Errorf("archive: wrap data key: %w", err)
	}
	m.Recipients = append(m.Recipients, apitypes.ManifestRecipient{
		KID: r.KeyID,
		Enc: w.Enc,
		CT:  w.CT,
	})
	return nil
}

// VerifyParts checks that every part named in m.Parts exists and has the
// claimed size and sha256 of its ciphertext, by opening it via open and
// streaming through a hasher. Returns the first ErrPartMismatch.
func VerifyParts(m *apitypes.Manifest, open func(name string) (io.ReadCloser, error)) error {
	for _, p := range m.Parts {
		if err := verifyOnePart(p, open); err != nil {
			return err
		}
	}
	return nil
}

func verifyOnePart(p apitypes.ManifestPart, open func(name string) (io.ReadCloser, error)) error {
	rc, err := open(p.Name)
	if err != nil {
		return ErrPartMismatch{Name: p.Name}
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return ErrPartMismatch{Name: p.Name}
	}
	if n != p.Size || hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
		return ErrPartMismatch{Name: p.Name}
	}
	return nil
}
