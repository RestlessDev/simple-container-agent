// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"io"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
)

// Recipient identifies one backup recipient (guide §16.2): a kid plus the
// raw 32-byte X25519 public key used to wrap the data key for it.
type Recipient struct {
	KeyID string
	Pub   [32]byte
}

// WrappedKey is one manifest recipient's wrapped data key. It is exactly
// seal.WrappedKey ({Enc, CT string}, base64url without padding).
type WrappedKey = seal.WrappedKey

// WrapDataKey wraps the raw data key for recipient r (HPKE, info
// "scagent-backup-v1", AAD = "<deployment_id>|<backup_id>|data_key"). It
// delegates to the seal package.
func WrapDataKey(dk DataKey, r Recipient, deploymentID, backupID string, rnd io.Reader) (WrappedKey, error) {
	return seal.WrapDataKey(r.Pub[:], dk, deploymentID, backupID, rnd)
}

// UnwrapDataKey opens a wrapped data key with the recipient's raw private
// key. Any failure — bad key, wrong deployment/backup id, tampering, or a
// wrap plaintext that is not exactly 32 bytes — returns seal.ErrDecrypt
// (the same opaque error the archive surfaces as ErrDecrypt).
func UnwrapDataKey(w WrappedKey, priv [32]byte, deploymentID, backupID string) (DataKey, error) {
	dk, err := seal.UnwrapDataKey(priv[:], w, deploymentID, backupID)
	if err != nil {
		return DataKey{}, err
	}
	return dk, nil
}
