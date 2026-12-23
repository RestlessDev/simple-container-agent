// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// raceImage is used by this test only, so that a delete really is the
// one that would remove it.
const raceImage = "docker.io/library/busybox:1.36"

// Deleting a deployment removes its image. Two deployments being created
// from that image at the same time must not lose it. SCA_E2E_RACE_ROUNDS
// sets how often this is tried (default 3).
func TestE2E_DeleteDuringCreateKeepsImage(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)
	ctx := context.Background()

	rounds := 3
	if v := os.Getenv("SCA_E2E_RACE_ROUNDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("SCA_E2E_RACE_ROUNDS: %v", err)
		}
		rounds = n
	}
	mem := int64(64 << 20)
	req := func(id string) apitypes.DeploymentRequest {
		return apitypes.DeploymentRequest{
			DeploymentID: id,
			Compose:      "services:\n  web:\n    image: " + raceImage + "\n    init: true\n    command: [\"sleep\", \"infinity\"]\n",
			Services:     map[string]apitypes.ServiceOverlay{"web": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}}},
		}
	}
	remove := func(id string) string {
		op, err := c.DeleteDeployment(ctx, id, client.WithPurgeVolumes(true))
		if err != nil {
			t.Fatalf("delete %s: %v", id, err)
		}
		return op.ID
	}

	old := "e2e-race-" + randSuffix()
	deployOK(t, c, req(old))
	for i := 1; i <= rounds; i++ {
		a, b := "e2e-race-a-"+randSuffix(), "e2e-race-b-"+randSuffix()
		purgeOnCleanup(t, a)
		purgeOnCleanup(t, b)
		ops := map[string]string{old: remove(old)}
		for _, id := range []string{a, b} {
			op, err := c.CreateDeployment(ctx, req(id))
			if err != nil {
				t.Fatalf("round %d: create %s: %v", i, id, err)
			}
			ops[id] = op.ID
		}
		for id, opID := range ops {
			if op := waitOp(t, c, opID); op.State != apitypes.OpSucceeded {
				t.Fatalf("round %d: %s of %s = %q (error %s)", i, op.Kind, id, op.State, mustJSONE2E(op.Error))
			}
		}
		if op := waitOp(t, c, remove(b)); op.State != apitypes.OpSucceeded {
			t.Fatalf("round %d: delete %s = %q", i, b, op.State)
		}
		old = a
	}

	// The image goes with its last user.
	if op := waitOp(t, c, remove(old)); op.State != apitypes.OpSucceeded {
		t.Fatalf("last delete = %q", op.State)
	}
	if out, _ := ssh(t, "sudo podman images -q "+raceImage); strings.TrimSpace(out) != "" {
		t.Fatalf("%s outlived its last deployment", raceImage)
	}
}
