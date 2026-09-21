// SPDX-License-Identifier: Apache-2.0

package seal

import (
	"encoding/base64"
	"io"
)

// WrappedKey is one manifest recipient's wrapped data key (guide §16.2):
// base64url without padding, living in manifest.json recipients[] as
// {kid, enc, ct}.
type WrappedKey struct {
	Enc string
	CT  string
}

// WrapDataKey wraps the raw 32-byte backup data key for one recipient
// (HPKE, same suite, info = BackupInfo, AAD = AADBackupDataKey). The wrap
// plaintext is the raw key bytes, not JSON (guide §16.2).
func WrapDataKey(recipientPub []byte, dataKey [32]byte, deploymentID, backupID string, rnd io.Reader) (WrappedKey, error) {
	enc, ct, err := sealWithInfo(recipientPub, dataKey[:], AADBackupDataKey(deploymentID, backupID), []byte(BackupInfo), rnd)
	if err != nil {
		return WrappedKey{}, err
	}
	return WrappedKey{
		Enc: base64.RawURLEncoding.EncodeToString(enc),
		CT:  base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// UnwrapDataKey opens a manifest data-key wrap. Any failure — bad key,
// wrong deployment/backup id, tampering, or a plaintext that is not
// exactly 32 bytes — returns ErrDecrypt.
func UnwrapDataKey(recipientPriv []byte, w WrappedKey, deploymentID, backupID string) ([32]byte, error) {
	var out [32]byte
	enc, err := base64.RawURLEncoding.DecodeString(w.Enc)
	if err != nil {
		return out, ErrDecrypt
	}
	ct, err := base64.RawURLEncoding.DecodeString(w.CT)
	if err != nil {
		return out, ErrDecrypt
	}
	pt, err := openWithInfo(recipientPriv, enc, ct, []byte(BackupInfo), AADBackupDataKey(deploymentID, backupID))
	if err != nil {
		return out, ErrDecrypt
	}
	if len(pt) != 32 {
		return out, ErrDecrypt
	}
	copy(out[:], pt)
	return out, nil
}
