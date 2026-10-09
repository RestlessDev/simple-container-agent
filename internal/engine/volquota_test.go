// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// hyphenQuotaReq has a hyphenated volume with its own quota and a second
// volume that falls under the stack's disk_quota_bytes.
func hyphenQuotaReq(id string) apitypes.DeploymentRequest {
	req := depReq(id, true)
	req.Compose = `services:
  db:
    image: docker.io/library/postgres:16
    volumes:
      - pg-data:/var/lib/postgresql/data
      - scratch:/scratch
volumes:
  pg-data: {}
  scratch: {}
`
	q := int64(1 << 30)
	disk := int64(4 << 30)
	req.Volumes = map[string]apitypes.VolumeOverlay{"pg-data": {QuotaBytes: &q}}
	if req.Resources == nil {
		req.Resources = &apitypes.Resources{}
	}
	req.Resources.DiskQuotaBytes = &disk
	return req
}

func TestCreate_VolumeQuotasUseFullNamesAndStackKey(t *testing.T) {
	env := newTestEngine(t)
	op := createAndWait(t, env, hyphenQuotaReq("my-app"))
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op = %s %s", op.State, op.ErrorJSON)
	}
	got := map[string]bool{}
	for _, c := range env.quota.calls {
		got[c] = true
	}
	if !got["volume:pg-data"] || !got["stack"] {
		t.Fatalf("quota calls = %v, want volume:pg-data and stack", env.quota.calls)
	}
	mounts, err := env.e.VolumeMounts(context.Background(), "my-app")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mounts["pg-data"]; !ok {
		t.Fatalf("VolumeMounts keys = %v, want pg-data (not \"data\")", mounts)
	}
}

func TestUpdate_AddedVolumeIsCreatedWithLabels(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	req := envReq("app-1", true, "prod")
	req.Compose += "  cache-v: {}\n"
	req.Compose = strings.Replace(req.Compose, "      - pgdata:/var/lib/postgresql/data\n",
		"      - pgdata:/var/lib/postgresql/data\n      - cache-v:/cache\n", 1)
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op = %s %s", op.State, op.ErrorJSON)
	}
	mounts, err := env.e.VolumeMounts(context.Background(), "app-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mounts["cache-v"]; !ok {
		t.Fatalf("added volume not created by the agent: %v", mounts)
	}
}
