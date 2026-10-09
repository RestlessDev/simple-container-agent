// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/url"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// CreateBackup starts a backup of a deployment (guide §16.3). It returns
// the operation; poll it with WaitOperation and read the BackupResult
// from the operation's Result.
func (c *Client) CreateBackup(ctx context.Context, id string, req apitypes.BackupRequest) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "POST", "/v1/deployments/"+id+"/backups", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListBackups lists a deployment's backups (guide §16.5).
func (c *Client) ListBackups(ctx context.Context, id string) ([]apitypes.BackupInfo, error) {
	var out apitypes.List[apitypes.BackupInfo]
	if err := c.do(ctx, "GET", "/v1/deployments/"+id+"/backups", nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// DiscoverBackups lists backups across targets (guide §16.5).
func (c *Client) DiscoverBackups(ctx context.Context, target, prefix string) ([]apitypes.BackupInfo, error) {
	q := url.Values{}
	if target != "" {
		q.Set("target", target)
	}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	var out apitypes.List[apitypes.BackupInfo]
	if err := c.do(ctx, "GET", "/v1/backups", q, nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// DeleteBackup deletes one backup's objects from a target (guide §16.5:
// DELETE /v1/backups/{backup_id}?target=&deployment_id=). It returns the
// backup.delete operation; its result is {backup_id, deployment_id,
// target, objects, bytes}. A backup that does not exist fails the
// operation with not_found.
func (c *Client) DeleteBackup(ctx context.Context, target, deploymentID, backupID string, opts ...CallOption) (*apitypes.Operation, error) {
	q := url.Values{}
	q.Set("target", target)
	q.Set("deployment_id", deploymentID)
	var out apitypes.Operation
	if err := c.do(ctx, "DELETE", "/v1/backups/"+url.PathEscape(backupID), q, nil, &out, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyBackup verifies a backup's integrity (guide §16.6).
func (c *Client) VerifyBackup(ctx context.Context, id string, req apitypes.VerifyBackupRequest) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "POST", "/v1/deployments/"+id+"/backups/verify", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
