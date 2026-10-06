// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/backup/s3"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// uploadManifest builds and uploads manifest.json last (guide §16.2): it is
// the commit point for a backup. Recipients each wrap the data key; the MAC
// authenticates the manifest with recipients+mac excluded.
func uploadManifest(ctx context.Context, client *s3.Client, dk archive.DataKey, req BackupRequest, recipients []archive.Recipient, backupID, base string, parts []apitypes.ManifestPart, totalBytes int64, agentID, agentVersion string) error {
	m := apitypes.Manifest{
		V:            1,
		BackupID:     backupID,
		DeploymentID: req.DeploymentID,
		AgentID:      agentID,
		AgentVersion: agentVersion,
		CreatedAt:    time.Now().UTC(),
		Consistency:  req.Consistency,
		Cipher:       "aes-256-gcm-chunked-v1",
		ChunkSize:    1 << 20,
		Compression:  "zstd",
		Parts:        parts,
	}

	// Wrap the data key to each recipient.
	for _, r := range recipients {
		w, err := archive.WrapDataKey(dk, archive.Recipient{KeyID: r.KeyID, Pub: r.Pub}, req.DeploymentID, backupID, rand.Reader)
		if err != nil {
			return err
		}
		m.Recipients = append(m.Recipients, apitypes.ManifestRecipient{
			KID: r.KeyID,
			Enc: w.Enc,
			CT:  w.CT,
		})
	}

	// MAC over canonicalized manifest (recipients + mac removed).
	mac, err := archive.ComputeManifestMAC(&m, dk)
	if err != nil {
		return err
	}
	m.MAC = mac

	raw, err := json.Marshal(&m)
	if err != nil {
		return err
	}

	// Upload manifest LAST.
	return client.PutObject(ctx, base+"/manifest.json", raw)
}
