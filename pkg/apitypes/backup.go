// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"regexp"
	"time"
)

// BackupTarget is one S3-compatible backup target (guide §16.1). PathStyle
// is a pointer because the guide's fleet-config example omits it while the
// §16.1 example spells `"path_style": false`; both must round-trip.
type BackupTarget struct {
	Endpoint          string       `json:"endpoint"`
	Region            string       `json:"region,omitempty"`
	Bucket            string       `json:"bucket"`
	Prefix            string       `json:"prefix,omitempty"`
	PathStyle         *bool        `json:"path_style,omitempty"`
	SealedCredentials *SealedValue `json:"sealed_credentials"`
	Recipients        []Recipient  `json:"recipients"`
}

// Recipient is one backup recipient (guide §16.1): kid plus a public key.
type Recipient struct {
	KID string `json:"kid"`
	Pub string `json:"pub"`
}

// BackupTargetsRequest is the body of PUT /agent/backup-targets
// (guide §16.1).
type BackupTargetsRequest struct {
	Targets map[string]BackupTarget `json:"targets"`
}

// BackupRequest is the body of POST /deployments/{id}/backups
// (guide §16.3).
type BackupRequest struct {
	Target      string      `json:"target"`
	Consistency string      `json:"consistency,omitempty"` // stop|hooks|live
	Recipients  []Recipient `json:"recipients,omitempty"`
	Note        string      `json:"note,omitempty"`
}

// BackupResult is the backup operation result (guide §16.3).
type BackupResult struct {
	BackupID  string   `json:"backup_id"`
	Target    string   `json:"target"`
	Bytes     int64    `json:"bytes"`
	Volumes   []string `json:"volumes"`
	DurationS int      `json:"duration_s"`
	Restarted bool     `json:"restarted"`
	// HookWarnings lists post backup hooks that failed (consistency
	// hooks); the backup itself completed (guide §16.3).
	HookWarnings []string `json:"hook_warnings,omitempty"`
}

// BackupInfo is one discovery item of the backup list endpoints (guide
// §16.5): {"deployment_id", "backup_id", "created_at", "bytes", "target"}.
type BackupInfo struct {
	DeploymentID string    `json:"deployment_id"`
	BackupID     string    `json:"backup_id"`
	CreatedAt    time.Time `json:"created_at"`
	Bytes        int64     `json:"bytes"`
	Target       string    `json:"target"`
}

// Manifest is the plaintext manifest.json of a backup (guide §16.2). The
// format is part of the API contract.
type Manifest struct {
	V            int                 `json:"v"`
	BackupID     string              `json:"backup_id"`
	DeploymentID string              `json:"deployment_id"`
	AgentID      string              `json:"agent_id"`
	AgentVersion string              `json:"agent_version"`
	CreatedAt    time.Time           `json:"created_at"`
	Consistency  string              `json:"consistency"`
	Cipher       string              `json:"cipher"`
	ChunkSize    int                 `json:"chunk_size"`
	Compression  string              `json:"compression"`
	Recipients   []ManifestRecipient `json:"recipients"`
	Parts        []ManifestPart      `json:"parts"`
	Volumes      []ManifestVolume    `json:"volumes"`
	MAC          string              `json:"mac"`
}

// ManifestRecipient is one wrapped data key in a Manifest (guide §16.2).
type ManifestRecipient struct {
	KID string `json:"kid"`
	Enc string `json:"enc"`
	CT  string `json:"ct"`
}

// ManifestPart is one encrypted part in a Manifest (guide §16.2).
type ManifestPart struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// ManifestVolume is one volume in a Manifest (guide §16.2).
type ManifestVolume struct {
	Name  string   `json:"name"`
	Parts []string `json:"parts"`
}

// MACBytes returns the canonical JSON the manifest MAC is computed over:
// the manifest with the mac and recipients fields removed (guide §16.2).
func (m *Manifest) MACBytes() ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return CanonicalJSON(raw, "mac", "recipients")
}

var backupIDPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z(-\d+)?$`)

// IsBackupID reports whether s matches the backup id format
// (guide §16.2): YYYY-MM-DDTHH-MM-SSZ with an optional -N suffix.
func IsBackupID(s string) bool { return backupIDPattern.MatchString(s) }

// VerifyBackupRequest is the body of POST /deployments/{id}/backups/verify
// (guide §16.6).
type VerifyBackupRequest struct {
	Target    string      `json:"target"`
	BackupID  string      `json:"backup_id"`
	SealedKey SealedValue `json:"sealed_key"`
}

// VerifyBackupResult is the verify operation result (guide §16.6).
type VerifyBackupResult struct {
	OK    bool  `json:"ok"`
	Parts int   `json:"parts"`
	Bytes int64 `json:"bytes"`
}

// BackupManifest is the wire name the guide (§16.2) uses for the archive
// manifest (apitypes.Manifest), which the test-fixture contract (47b-i)
// resolves to this alias so the guide's `type=BackupManifest` marker finds
// a real apitypes type. The archive package reads/writes Manifest directly.
type BackupManifest = Manifest
