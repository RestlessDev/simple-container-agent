// SPDX-License-Identifier: Apache-2.0

// Package backup orchestrates backups and restores to S3-compatible
// object stores. It bridges the encrypted archive format
// (internal/backup/archive) with the S3 client (internal/backup/s3), the
// lifecycle primitives of the engine, and the HTTP API (backupapi).
package backup

import (
	"context"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
)

// Target is a configured S3-compatible backup target (guide §16.1).
// Credentials are stored encrypted at rest elsewhere (the DB); this struct
// carries the parts needed to build an s3.Client.
type Target struct {
	Name      string
	Endpoint  string
	Region    string
	Bucket    string
	Prefix    string
	PathStyle bool
	// Recipients from the target config (added to every backup's recipients).
	Recipients []archive.Recipient
}

// Store frontends target configuration. The default implementation
// (internal/apiserver/backupapi) merges CP-pushed and fleet targets.
type Store interface {
	Get(ctx context.Context, name string) (Target, error)
	All(ctx context.Context) ([]Target, error)
}
