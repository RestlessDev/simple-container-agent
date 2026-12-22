// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

const builderCompose = `services:
  ws:
    image: quay.io/buildah/stable:latest
    user: root
    command: ["sleep", "infinity"]
  registry:
    image: docker.io/library/registry:2
`

func builderRequest(id, profile string) apitypes.DeploymentRequest {
	mem := int64(1 << 30)
	return apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      builderCompose,
		Services: map[string]apitypes.ServiceOverlay{
			"ws": {Profile: profile, Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
		},
	}
}

const buildahBuild = `mkdir -p /tmp/b && printf 'FROM docker.io/library/alpine:3.20\nRUN apk add --no-cache curl && echo built > /built\n' > /tmp/b/Dockerfile && ` +
	`buildah bud --storage-driver=vfs --isolation=chroot -t registry:5000/app:1 /tmp/b 2>&1`

// guide §12.5: without the local opt-in the builder profile is refused.
func TestE2E_BuilderRefusedWithoutLocalOptIn(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)
	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	op, err := c.CreateDeployment(context.Background(), builderRequest(id, apitypes.ProfileBuilder))
	if err == nil {
		op = waitOp(t, c, op.ID)
		if op.State == apitypes.OpSucceeded {
			t.Fatal("builder profile admitted without features.image_builds")
		}
		if !strings.Contains(string(mustJSONE2E(op.Error)), apitypes.RuleBuilderNotAllowed) {
			t.Fatalf("error = %+v, want %s", op.Error, apitypes.RuleBuilderNotAllowed)
		}
		return
	}
	if !strings.Contains(err.Error(), apitypes.RuleBuilderNotAllowed) {
		t.Fatalf("create error = %v, want %s", err, apitypes.RuleBuilderNotAllowed)
	}
}

// guide §12.5: a builder service builds an image with a RUN step and
// pushes it to a registry; the same service without the profile cannot,
// and the escape checks hold.
func TestE2E_BuilderBuildsAndPushes(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	setLocalFeature(t, "image_builds", true)
	c := newClient(t, env.AgentURL())
	pushFeatureFlags(t, c, time.Now().Unix(), map[string]bool{"image_builds": true})
	info, err := c.AgentInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !info.Capabilities["image_builds"] {
		t.Fatalf("capabilities.image_builds = false (preflight failed?): %v", info.Capabilities)
	}
	deploy := func(profile string) string {
		id := "e2e-" + randSuffix()
		t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
		op, err := c.CreateDeployment(context.Background(), builderRequest(id, profile))
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		if op = waitOp(t, c, op.ID); op.State != apitypes.OpSucceeded {
			t.Fatalf("create op = %q (error %v)", op.State, op.Error)
		}
		return id
	}

	// Control: the default hardening stops the same build.
	plain := deploy(apitypes.ProfileDefault)
	if out, rc := gapExec(t, plain, "ws", "root", buildahBuild); rc == 0 {
		t.Fatalf("the build works without the profile, so the profile is not needed: %s", out)
	}
	// Wait: the delete also removes the images the next deployment needs.
	del, err := c.DeleteDeployment(context.Background(), plain, client.WithPurgeVolumes(true))
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	waitOp(t, c, del.ID)

	id := deploy(apitypes.ProfileBuilder)
	if out, rc := gapExec(t, id, "ws", "root", buildahBuild); rc != 0 {
		t.Fatalf("build: exit %d: %s", rc, out)
	}
	if out, rc := gapExec(t, id, "ws", "root", "buildah push --storage-driver=vfs --tls-verify=false registry:5000/app:1 2>&1"); rc != 0 {
		t.Fatalf("push: exit %d: %s", rc, out)
	}
	// Read the result back from the registry, not from the local store.
	out, rc := gapExec(t, id, "ws", "root", "buildah rmi --storage-driver=vfs -a -f >/dev/null 2>&1; "+
		"c=$(buildah from --storage-driver=vfs --tls-verify=false registry:5000/app:1) && cat $(buildah mount --storage-driver=vfs $c)/built")
	if rc != 0 || !strings.Contains(out, "built") {
		t.Fatalf("pull back: exit %d: %s", rc, out)
	}
	label, _ := gapExec(t, id, "ws", "root", "cat /proc/self/attr/current")
	t.Logf("AppArmor label: %s", strings.TrimSpace(label))
	checkNoHostFilesystem(t, id, "build")
}
