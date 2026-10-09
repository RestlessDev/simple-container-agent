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
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Decommissioner wipes the agent (guide §10.8): stops and deletes all
// stacks, removes secrets, keys and firewall rules, and leaves the VM
// ready to destroy or re-register. Irreversible.
type Decommissioner struct {
	Store    *state.Store
	Engine   DecommissionEngine
	Podman   DecommissionPodman
	Firewall DecommissionFirewall
	WG       DecommissionWG
	Identity *identity.Identity
	Reg      *register.IdentityStore
	Ops      *ops.Service
	DataDir  string
	// RuntimeDir holds the at-rest key when persist_secrets is false.
	RuntimeDir string
	Log        *slog.Logger
}

// DecommissionEngine deletes deployments (the engine satisfies it).
type DecommissionEngine interface {
	Delete(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error)
}

// DecommissionPodman lists and removes agent-created secrets and
// networks (podman.Client satisfies it).
type DecommissionPodman interface {
	ListSecrets(ctx context.Context) ([]podman.SecretInfo, error)
	RemoveSecret(ctx context.Context, name string) error
	ListNetworks(ctx context.Context) ([]podman.NetworkInfo, error)
	RemoveNetwork(ctx context.Context, name string) error
}

// DecommissionFirewall removes the inet scagent table
// (*firewall.Applier satisfies it).
type DecommissionFirewall interface {
	Remove(ctx context.Context) error
}

// DecommissionWG brings the tunnel down (*wireguard.Manager satisfies
// it).
type DecommissionWG interface {
	Down(ctx context.Context) error
}

// Decommission runs the wipe as an operation of kind
// agent.decommission. Partial failures are retryable: the operation
// records the first error and the caller can run it again.
func (d *Decommissioner) Decommission(ctx context.Context) (apitypes.Operation, error) {
	op, err := d.Ops.Start(ctx, "", apitypes.OpAgentDecommission, "decommission")
	if err != nil {
		return apitypes.Operation{}, err
	}
	go d.run(ctx, op.ID)
	return op, nil
}

func (d *Decommissioner) run(ctx context.Context, opID string) {
	finish := func(err error) {
		if err != nil {
			d.Ops.Fail(ctx, opID, err)
			return
		}
		d.Ops.Succeed(ctx, opID, nil)
	}
	if err := d.wipe(ctx); err != nil {
		finish(err)
		return
	}
	finish(nil)
}

// wipe performs the decommission steps in order; the first error stops
// the wipe and is retryable.
func (d *Decommissioner) wipe(ctx context.Context) error {
	// 1. Delete every deployment through the engine (purge volumes).
	deps, err := d.Store.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return fmt.Errorf("decommission: list deployments: %w", err)
	}
	for _, dep := range deps {
		if _, err := d.Engine.Delete(ctx, dep.ID, engine.DeleteOptions{PurgeVolumes: true}); err != nil {
			return fmt.Errorf("decommission: delete %s: %w", dep.ID, err)
		}
	}
	// 2. Remove podman secrets and networks created by the agent.
	if err := d.removePodmanArtifacts(ctx); err != nil {
		return err
	}
	// 3. Wipe keys, identity and secrets rows.
	if err := d.wipeKeys(); err != nil {
		return err
	}
	// 4. Remove the firewall table and the tunnel.
	if err := d.Firewall.Remove(ctx); err != nil {
		return fmt.Errorf("decommission: firewall remove: %w", err)
	}
	if err := d.WG.Down(ctx); err != nil {
		return fmt.Errorf("decommission: wireguard down: %w", err)
	}
	// 5. Delete the registered marker.
	if err := d.Reg.Delete(ctx); err != nil {
		return fmt.Errorf("decommission: delete registration: %w", err)
	}
	return nil
}

// removePodmanArtifacts removes agent-created secrets and networks
// (named scagent-<dep>-<name>, compose/translate).
func (d *Decommissioner) removePodmanArtifacts(ctx context.Context) error {
	secrets, err := d.Podman.ListSecrets(ctx)
	if err != nil {
		return fmt.Errorf("decommission: list secrets: %w", err)
	}
	for _, s := range secrets {
		if strings.HasPrefix(s.Name, "scagent-") {
			if err := d.Podman.RemoveSecret(ctx, s.Name); err != nil {
				return fmt.Errorf("decommission: remove secret %s: %w", s.Name, err)
			}
		}
	}
	networks, err := d.Podman.ListNetworks(ctx)
	if err != nil {
		return fmt.Errorf("decommission: list networks: %w", err)
	}
	for _, n := range networks {
		if strings.HasPrefix(n.Name, "scagent-") {
			if err := d.Podman.RemoveNetwork(ctx, n.Name); err != nil {
				return fmt.Errorf("decommission: remove network %s: %w", n.Name, err)
			}
		}
	}
	return nil
}

// wipeKeys deletes the identity key directory and the at-rest key.
func (d *Decommissioner) wipeKeys() error {
	keysDir := filepath.Join(d.DataDir, "keys")
	if err := os.RemoveAll(keysDir); err != nil {
		return fmt.Errorf("decommission: wipe keys: %w", err)
	}
	if err := os.Remove(filepath.Join(d.DataDir, "atrest.key")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("decommission: wipe at-rest key: %w", err)
	}
	if d.RuntimeDir != "" {
		if err := os.Remove(filepath.Join(d.RuntimeDir, "atrest.key")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("decommission: wipe at-rest key: %w", err)
		}
	}
	return nil
}

// waitForDecommission polls the operation until it finishes (used by
// the CLI after POST /agent/decommission).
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
