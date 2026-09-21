// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"testing"
)

func TestManifest_BackupIDPattern(t *testing.T) {
	valid := []string{
		"2026-09-20T03-00-00Z",
		"2026-09-20T03-00-00Z-1",
		"2026-09-20T03-00-00Z-42",
		"2024-02-29T23-59-59Z",
	}
	for _, s := range valid {
		if !IsBackupID(s) {
			t.Errorf("IsBackupID(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"",
		"2026-09-20T03:00:00Z", // colons, not dashes
		"2026-09-20",
		"2026-09-20T03-00-00",   // no Z
		"2026-09-20T03-00-00Z-", // empty suffix
		"2026-09-20T03-00-00z",
		"backup-1",
	}
	for _, s := range invalid {
		if IsBackupID(s) {
			t.Errorf("IsBackupID(%q) = true, want false", s)
		}
	}
}

func TestManifest_RecipientsUseKidEncCT(t *testing.T) {
	fixture := specFixture(t, "manifest.json")
	var m Manifest
	if err := json.Unmarshal(fixture, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(m.Recipients) != 2 {
		t.Fatalf("recipients = %d, want 2", len(m.Recipients))
	}
	for _, r := range m.Recipients {
		if r.KID == "" || r.Enc == "" || r.CT == "" {
			t.Errorf("recipient %+v must have kid, enc and ct", r)
		}
	}
}

func TestBackupTarget_RecipientsUseKidPub(t *testing.T) {
	fixture := specFixture(t, "backup_targets.json")
	var req BackupTargetsRequest
	if err := json.Unmarshal(fixture, &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	target, ok := req.Targets["b2-main"]
	if !ok {
		t.Fatalf("missing b2-main target")
	}
	if len(target.Recipients) != 2 {
		t.Fatalf("recipients = %d, want 2", len(target.Recipients))
	}
	for _, r := range target.Recipients {
		if r.KID == "" || r.Pub == "" {
			t.Errorf("recipient %+v must have kid and pub", r)
		}
	}
}
