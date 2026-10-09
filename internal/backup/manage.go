// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/backup/s3"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// DeleteResult is the result of a backup.delete operation (guide §16.5).
type DeleteResult struct {
	BackupID     string `json:"backup_id"`
	DeploymentID string `json:"deployment_id"`
	Target       string `json:"target"`
	Objects      int    `json:"objects"`
	Bytes        int64  `json:"bytes"`
}

// ListBackups lists one deployment's backups on a target by reading the
// manifests under <target prefix>/<deployment_id>/, newest first. It
// backs retention (guide §16.4).
func (r *Restorer) ListBackups(ctx context.Context, targetName, depID string) ([]BackupInfo, error) {
	t, err := r.Store.Get(ctx, targetName)
	if err != nil {
		return nil, err
	}
	client, err := r.buildClient(ctx, t)
	if err != nil {
		return nil, err
	}
	objs, err := client.ListObjects(ctx, depPrefix(t, depID))
	if err != nil {
		return nil, err
	}
	var out []BackupInfo
	for _, o := range objs {
		if !strings.HasSuffix(o.Key, "/manifest.json") {
			continue
		}
		m, err := readManifest(ctx, client, o.Key)
		if err != nil || m.DeploymentID != depID || m.BackupID == "" {
			continue
		}
		var n int64
		for _, p := range m.Parts {
			n += p.Size
		}
		out = append(out, BackupInfo{DeploymentID: depID, BackupID: m.BackupID, CreatedAt: m.CreatedAt, Bytes: n, Target: targetName})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// DeleteBackup deletes a backup's objects from the target: the manifest
// first, so the backup disappears atomically (a half-deleted backup is
// never listed or restorable), then every remaining part under the
// backup's prefix (guide §16.5). A backup without a manifest is
// 404 not_found.
func (r *Restorer) DeleteBackup(ctx context.Context, targetName, depID, backupID string) (*DeleteResult, error) {
	client, base, err := r.prepare(ctx, targetName, depID, backupID)
	if err != nil {
		return nil, err
	}
	res := &DeleteResult{BackupID: backupID, DeploymentID: depID, Target: targetName}
	if err := client.HeadObject(ctx, base+"/manifest.json"); err != nil {
		var he *s3.HTTPError
		if errors.As(err, &he) && he.StatusCode == 404 {
			return nil, apierr.NewCode(apierr.NotFound, "backup not found").
				WithDetails("backup_id", backupID)
		}
		return nil, err
	}
	if err := client.DeleteObject(ctx, base+"/manifest.json"); err != nil {
		return nil, err
	}
	res.Objects++
	objs, err := client.ListObjects(ctx, base+"/")
	if err != nil {
		return res, err
	}
	for _, o := range objs {
		if err := client.DeleteObject(ctx, o.Key); err != nil {
			return res, err
		}
		res.Objects++
		res.Bytes += o.Size
	}
	return res, nil
}

func readManifest(ctx context.Context, client *s3.Client, key string) (apitypes.Manifest, error) {
	var m apitypes.Manifest
	raw, err := client.GetObjectBytes(ctx, key)
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(raw, &m)
	return m, err
}
