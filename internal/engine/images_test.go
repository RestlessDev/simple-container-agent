// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

const sharedImage = "docker.io/library/nginx:1.27"

// imageReq is a one-service deployment of image, created stopped.
func imageReq(id, image string) apitypes.DeploymentRequest {
	start := false
	return apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      "services:\n  web:\n    image: " + image + "\n",
		Start:        &start,
	}
}

// gatedPodman stops the first call of one method until release is closed.
type gatedPodman struct {
	podman.Client
	method  string
	entered chan struct{}
	release chan struct{}
}

func gate(env *testEnv, method string) *gatedPodman {
	g := &gatedPodman{Client: env.fake, method: method, entered: make(chan struct{}), release: make(chan struct{})}
	env.e.deps.Podman = g
	return g
}

func (g *gatedPodman) wait(method string) {
	if method == g.method {
		close(g.entered)
		<-g.release
	}
}

// PullImage stops after the image arrived and before the caller knows.
func (g *gatedPodman) PullImage(ctx context.Context, ref string, auth *podman.RegistryAuth) (string, error) {
	d, err := g.Client.PullImage(ctx, ref, auth)
	g.wait("PullImage")
	return d, err
}

func (g *gatedPodman) CreateContainer(ctx context.Context, s podman.ContainerSpec) (string, error) {
	g.wait("CreateContainer")
	return g.Client.CreateContainer(ctx, s)
}

func hasImage(env *testEnv, ref string) bool {
	_, err := env.fake.InspectImage(context.Background(), ref)
	return err == nil
}

// The December VM run: a delete removed the image another create had just
// pulled, and that create failed with "internal error".
func TestDelete_KeepsImageOfCreateInFlight(t *testing.T) {
	for _, at := range []string{"PullImage", "CreateContainer"} {
		t.Run(at, func(t *testing.T) {
			env := newTestEngine(t)
			ctx := context.Background()
			createAndWait(t, env, imageReq("app-a", sharedImage))

			g := gate(env, at)
			opB, err := env.e.Create(ctx, imageReq("app-b", sharedImage))
			if err != nil {
				t.Fatal(err)
			}
			<-g.entered
			res := resultDelete(t, deleteAndWait(t, env, "app-a", DefaultDeleteOptions()))
			kept := hasImage(env, sharedImage)
			close(g.release)
			b := waitForOpAdvancing(t, env, opB.ID)

			if !kept || res.Removed.Images != 0 {
				t.Errorf("the delete removed the image of a create in flight (removed.images = %d)", res.Removed.Images)
			}
			if b.State != apitypes.OpSucceeded {
				t.Fatalf("create of app-b = %s: %s", b.State, b.ErrorJSON)
			}
			// The last user takes the image with it.
			if res := resultDelete(t, deleteAndWait(t, env, "app-b", DefaultDeleteOptions())); res.Removed.Images != 1 || hasImage(env, sharedImage) {
				t.Fatalf("removed.images = %d, image left = %v", res.Removed.Images, hasImage(env, sharedImage))
			}
		})
	}
}

// Start recreates a missing container from the local image without
// pulling, so another deployment's delete must leave that image.
func TestDelete_KeepsImageOfDeploymentWithoutContainer(t *testing.T) {
	env := newTestEngine(t)
	ctx := context.Background()
	createAndWait(t, env, imageReq("app-a", sharedImage))
	createAndWait(t, env, imageReq("app-b", sharedImage))
	if err := env.fake.RemoveContainer(ctx, containerIDFor(t, env, "app-b", "web"), true); err != nil {
		t.Fatal(err)
	}
	deleteAndWait(t, env, "app-a", DefaultDeleteOptions())
	if op := startAndWait(t, env, "app-b", ""); op.State != apitypes.OpSucceeded {
		t.Fatalf("start of app-b = %s: %s", op.State, op.ErrorJSON)
	}
}

// Two deletes of the same image must not each leave it to the other.
func TestDelete_ConcurrentDeletesRemoveSharedImage(t *testing.T) {
	env := newTestEngine(t)
	ctx := context.Background()
	ids := []string{"app-a", "app-b"}
	for _, id := range ids {
		createAndWait(t, env, imageReq(id, sharedImage))
	}
	var ops []string
	for _, id := range ids {
		op, err := env.e.Delete(ctx, id, DefaultDeleteOptions())
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, op.ID)
	}
	for _, id := range ops {
		if op := waitForOpAdvancing(t, env, id); op.State != apitypes.OpSucceeded {
			t.Fatalf("delete = %s: %s", op.State, op.ErrorJSON)
		}
	}
	if hasImage(env, sharedImage) {
		t.Fatal("the image outlived both deployments")
	}
}

// A create that failed no longer needs its image.
func TestDelete_FailedCreateDoesNotHoldImage(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, imageReq("app-a", sharedImage))
	env.fake.FailOnce("CreateContainer", errors.New("no"))
	op, err := env.e.Create(context.Background(), imageReq("app-b", sharedImage))
	if err != nil {
		t.Fatal(err)
	}
	if op := waitForOpAdvancing(t, env, op.ID); op.State != apitypes.OpFailed {
		t.Fatalf("create = %s, want failed", op.State)
	}
	if res := resultDelete(t, deleteAndWait(t, env, "app-a", DefaultDeleteOptions())); res.Removed.Images != 1 {
		t.Fatalf("removed.images = %d, want 1", res.Removed.Images)
	}
}

func TestImageKey(t *testing.T) {
	for ref, want := range map[string]string{
		"nginx":                      "docker.io/library/nginx:latest",
		"nginx:1.27":                 sharedImage,
		"docker.io/library/nginx":    "docker.io/library/nginx:latest",
		"acme/app:2":                 "docker.io/acme/app:2",
		"ghcr.io/acme/app":           "ghcr.io/acme/app:latest",
		"localhost/app:dev":          "localhost/app:dev",
		"registry:5000/app":          "registry:5000/app:latest",
		"ghcr.io/acme/app@sha256:ab": "ghcr.io/acme/app@sha256:ab",
	} {
		if got := imageKey(ref); got != want {
			t.Errorf("imageKey(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestImageHolds_ReleasedByLastHolder(t *testing.T) {
	var h imageHolds
	first, second := h.hold("nginx:1.27"), h.hold(sharedImage)
	first()
	if h.held[sharedImage] != 1 {
		t.Fatalf("held = %v, want one holder left", h.held)
	}
	second()
	if len(h.held) != 0 {
		t.Fatalf("held = %v, want none", h.held)
	}
}

// An update to a new image holds it the same way, and lets go at the end.
func TestDelete_KeepsImageOfUpdateInFlight(t *testing.T) {
	env := newTestEngine(t)
	ctx := context.Background()
	createAndWait(t, env, imageReq("app-a", sharedImage))
	createAndWait(t, env, imageReq("app-b", "docker.io/library/nginx:1.26"))

	g := gate(env, "PullImage")
	op, err := env.e.Update(ctx, "app-b", imageReq("app-b", sharedImage), UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	<-g.entered
	deleteAndWait(t, env, "app-a", DefaultDeleteOptions())
	close(g.release)
	if op := waitForOpAdvancing(t, env, op.ID); op.State != apitypes.OpSucceeded {
		t.Fatalf("update = %s: %s", op.State, op.ErrorJSON)
	}
	if len(env.e.images.held) != 0 {
		t.Fatalf("still held after the update: %v", env.e.images.held)
	}
}

func TestRemoveUnusedImage_Errors(t *testing.T) {
	env := newTestEngine(t)
	ctx := context.Background()
	boom := errors.New("boom")
	env.fake.FailOnce("RemoveImage", boom)
	if ok, err := env.e.removeUnusedImage(ctx, "app-a", sharedImage); ok || !errors.Is(err, boom) {
		t.Fatalf("podman error: got %v, %v", ok, err)
	}
	if ok, err := env.e.removeUnusedImage(ctx, "app-a", sharedImage); ok || err != nil {
		t.Fatalf("image already gone: got %v, %v", ok, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if ok, err := env.e.removeUnusedImage(canceled, "app-a", sharedImage); ok || err == nil {
		t.Fatalf("store error: got %v, %v", ok, err)
	}
}
