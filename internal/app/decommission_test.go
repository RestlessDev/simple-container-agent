// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func (e *testEnv) decommissioner() *Decommissioner {
	return &Decommissioner{
		Store: e.st, Engine: e.engine, Podman: e.podman, Firewall: e.fw,
		WG: e.wg, Identity: e.ident, Reg: e.reg, Ops: e.ops,
		DataDir: e.cfg.Agent.DataDir, Log: slog.New(slog.DiscardHandler),
	}
}

func (e *testEnv) addDeployment(id string) {
	e.t.Helper()
	if err := e.st.CreateDeployment(context.Background(), state.Deployment{
		ID: id, State: "running", Desired: "running", SpecJSON: []byte("{}"),
	}); err != nil {
		e.t.Fatal(err)
	}
}

// waitForDecommission polls the operation until it finishes.
func waitForDecommission(ctx context.Context, ops *ops.Service, opID string, max time.Duration) error {
	deadline := time.Now().Add(max)
	for {
		op, err := ops.Get(ctx, opID)
		if err != nil {
			return err
		}
		switch op.State {
		case apitypes.OpSucceeded:
			return nil
		case apitypes.OpFailed:
			return fmt.Errorf("decommission failed: %s", op.Error)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("decommission timed out")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// The handler returns as soon as the wipe starts, which cancels the
// request's context. The wipe must carry on.
func TestDecommission_OutlivesItsRequest(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.addDeployment("dep1")
	e.ops.Clock = sys.RealClock{} // waiting for the delete polls
	ctx, cancel := context.WithCancel(context.Background())
	e.engine.onDelete = func(opID string) {
		cancel()
		_ = e.ops.Succeed(context.Background(), opID, nil)
	}
	op, err := e.decommissioner().Decommission(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := waitForDecommission(context.Background(), e.ops, op.ID, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if !e.fw.removed {
		t.Error("the wipe stopped with the request")
	}
}

// Deleting a deployment happens in the background: nothing it still needs
// may go before it is done, and its failure fails the decommission.
func TestDecommission_WaitsForDeletes(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.addDeployment("dep1")
	e.ops.Clock = sys.RealClock{} // waiting for the delete polls
	e.podman.networks = []podman.NetworkInfo{{Name: "scagent-dep1-default"}}
	started := make(chan string, 1)
	e.engine.onDelete = func(opID string) { started <- opID }
	d := e.decommissioner()
	var logged strings.Builder
	d.Log = slog.New(slog.NewTextHandler(&logged, nil))
	op, err := d.Decommission(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	del := <-started
	time.Sleep(50 * time.Millisecond)
	if e.order.index("podman.listnetworks") >= 0 {
		t.Error("networks were removed while the deployment was still being deleted")
	}
	if err := e.ops.Fail(context.Background(), del, errors.New("volume is busy")); err != nil {
		t.Fatal(err)
	}
	err = waitForDecommission(context.Background(), e.ops, op.ID, 5*time.Second)
	if err == nil || !strings.Contains(logged.String(), "delete dep1") {
		t.Errorf("err = %v, log = %q; want the failed delete of dep1", err, logged.String())
	}
	if _, ok, _ := e.reg.Get(context.Background()); !ok {
		t.Error("the registration was deleted although the wipe failed")
	}
}

func TestDecommission_RemovesOnlyItsOwnArtifacts(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.podman.secrets = []podman.SecretInfo{{Name: "scagent-a-db"}, {Name: "mine"}}
	e.podman.networks = []podman.NetworkInfo{{Name: "podman"}, {Name: "scagent-a-default"}}
	d := e.decommissioner()
	d.RuntimeDir = t.TempDir()
	keys := []string{filepath.Join(d.DataDir, "atrest.key"), filepath.Join(d.RuntimeDir, "atrest.key")}
	for _, k := range keys {
		if err := os.WriteFile(k, []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.wipe(context.Background()); err != nil {
		t.Fatal(err)
	}
	var removed []string
	for _, c := range e.order.order() {
		if strings.HasPrefix(c, "podman.remove") {
			removed = append(removed, c)
		}
	}
	if got := strings.Join(removed, " "); got != "podman.removesecret podman.removenetwork" {
		t.Errorf("removals = %q, want one secret and one network", got)
	}
	for _, k := range keys {
		if _, err := os.Stat(k); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", k, err)
		}
	}
}

// failingPodman fails one call.
type failingPodman struct {
	*fakePodman
	fail string
}

func (f failingPodman) err(call string) error {
	if f.fail == call {
		return errors.New(call + " failed")
	}
	return nil
}

func (f failingPodman) ListSecrets(context.Context) ([]podman.SecretInfo, error) {
	return []podman.SecretInfo{{Name: "scagent-a"}}, f.err("ListSecrets")
}
func (f failingPodman) RemoveSecret(context.Context, string) error { return f.err("RemoveSecret") }
func (f failingPodman) ListNetworks(context.Context) ([]podman.NetworkInfo, error) {
	return []podman.NetworkInfo{{Name: "scagent-a"}}, f.err("ListNetworks")
}
func (f failingPodman) RemoveNetwork(context.Context, string) error { return f.err("RemoveNetwork") }

type failingHost struct{}

func (failingHost) Remove(context.Context) error { return errors.New("firewall failed") }
func (failingHost) Down(context.Context) error   { return errors.New("tunnel failed") }

// Every failure stops the wipe before the registration goes, so that the
// control plane can still ask for it again.
func TestDecommission_FailuresKeepTheRegistration(t *testing.T) {
	cases := map[string]func(e *testEnv, d *Decommissioner){
		"firewall failed": func(_ *testEnv, d *Decommissioner) { d.Firewall = failingHost{} },
		"tunnel failed":   func(_ *testEnv, d *Decommissioner) { d.WG = failingHost{} },
		"wipe at-rest key": func(_ *testEnv, d *Decommissioner) {
			// A directory with content cannot be removed as a file.
			if err := os.MkdirAll(filepath.Join(d.DataDir, "atrest.key", "x"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
	}
	for _, call := range []string{"ListSecrets", "RemoveSecret", "ListNetworks", "RemoveNetwork"} {
		cases[call+" failed"] = func(e *testEnv, d *Decommissioner) { d.Podman = failingPodman{e.podman, call} }
	}
	for want, breakIt := range cases {
		e := newTestEnv(t)
		e.register()
		d := e.decommissioner()
		breakIt(e, d)
		if err := d.wipe(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("wipe = %v, want %q", err, want)
		}
		if _, ok, _ := e.reg.Get(context.Background()); !ok {
			t.Errorf("%s: the registration is gone", want)
		}
	}
	e := newTestEnv(t)
	_ = e.st.Close()
	if err := e.decommissioner().wipe(context.Background()); err == nil {
		t.Error("wipe on a closed database: no error")
	}
	if _, err := e.decommissioner().Decommission(context.Background()); err == nil {
		t.Error("Decommission on a closed database: no error")
	}
}

func TestWaitOp_Unfinished(t *testing.T) {
	e := newTestEnv(t)
	if err := waitOp(context.Background(), e.ops, "missing"); err == nil {
		t.Error("an unknown operation: no error")
	}
	op, err := e.ops.Start(context.Background(), "", apitypes.OpAgentDecommission)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitOp(ctx, e.ops, op.ID); err == nil {
		t.Error("a cancelled wait: no error")
	}
}
