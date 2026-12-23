// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// RestoreEngine implements internal/backup.RestoreEngine (task 45
// production wiring): the engine-side half of the restore pipeline
// (guide §16.6 steps 7-12). The Restorer drives the phase order —
// skeleton, volume swap, secret reseal, stack build, teardown on
// failure — and this adapter turns each phase into the same steps the
// create/start pipelines run, so restored deployments behave exactly
// like created ones.
//
// Secrets policy: the backup's spec part carries NO secret fields (the
// engine writes it via BackupSpec, which scrubs them) and the secrets
// part carries portable plaintext (BackupSecrets). ResealSecrets
// re-seals that plaintext to THIS agent's encryption key under the new
// deployment's AADs and wraps it at rest, so a restored deployment
// works on the destination host no matter which host produced the
// backup.
type RestoreEngine struct {
	e *Engine
	// mounts resolves volume base names to mountpoints. It defaults to
	// Engine.VolumeMounts; tests override it to point at temp dirs so
	// the rename-based swap never touches host paths.
	mounts func(ctx context.Context, depID string) (map[string]string, error)
}

// NewRestoreEngine wires the adapter to an engine.
func NewRestoreEngine(e *Engine) *RestoreEngine {
	return &RestoreEngine{e: e, mounts: e.VolumeMounts}
}

// CreateSkeleton creates the deployment with start:false, empty
// quota'd volumes, the networks, the firewall and allocated ports and
// id-map slot — but no containers, no pulled images and no secret
// objects (guide §16.6 step 7). It returns the id-map base of the
// allocated slot (1_000_000 + index*65536, A1) and the volume
// mountpoints keyed by base name. The skeleton is the swap's staging
// target and the base the build phase completes; a failure tears it
// all down.
func (r *RestoreEngine) CreateSkeleton(ctx context.Context, req apitypes.DeploymentRequest) (int, map[string]string, error) {
	e := r.e
	// A skeleton is never started, whatever the backup's start flag
	// said (buildCreateReq already clears it; this is the back stop).
	start := false
	req.Start = &start
	skr := &run{e: e, ctx: ctx, req: req, depID: req.DeploymentID, willRun: false}

	steps := []struct {
		name string
		fn   func(context.Context, *run) error
	}{
		{"validate", e.stepValidate},
		{"admit", e.stepAdmit},
		{"persist", e.stepPersist},
		{"plan", func(ctx context.Context, r *run) error {
			// The skeleton is planned with the kept allocations and the
			// original image refs (nothing is pulled yet), like the
			// lifecycle ops plan stored deployments.
			plan, err := e.lifecyclePlan(r)
			if err != nil {
				return err
			}
			r.plan = plan
			return nil
		}},
		{"networks", e.stepNetworks},
		{"volumes", e.stepVolumes},
		{"quota", e.stepQuota},
		{"finalize", func(ctx context.Context, r *run) error {
			// Mark the row stopped without persisting services: the
			// containers do not exist yet, and BuildStack's finalize
			// persists the real service rows.
			return e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
				d.State = apitypes.StateStopped
				d.Desired = apitypes.StateStopped
			})
		}},
	}
	for _, s := range steps {
		if err := s.fn(ctx, skr); err != nil {
			rbErr := e.rollback(ctx, skr)
			delErr := e.deps.Store.DeleteDeployment(ctx, skr.depID)
			return 0, nil, fmt.Errorf("engine: restore skeleton: %s: %w (rollback %v, delete %v)", s.name, err, rbErr, delErr)
		}
	}

	mounts, err := e.VolumeMounts(ctx, skr.depID)
	if err != nil {
		return 0, nil, err
	}
	dep, err := e.deps.Store.GetDeployment(ctx, skr.depID)
	if err != nil {
		return 0, nil, err
	}
	base := HostBaseForIndex(dep.IDMapIndex)
	return base, mounts, nil
}

// SwapInVolumes atomically replaces each skeleton volume's contents
// with the staged tree the Restorer extracted next to its mountpoint
// (guide §16.6 step 8: "swaps it in only when complete"). A failure
// between volumes leaves the earlier swaps applied; the Restorer tears
// the whole skeleton down on error.
func (r *RestoreEngine) SwapInVolumes(ctx context.Context, depID string, staged map[string]string) error {
	if r.mounts == nil {
		return errors.New("engine: restore swap: no mount resolver")
	}
	mounts, err := r.mounts(ctx, depID)
	if err != nil {
		return fmt.Errorf("engine: restore swap: %w", err)
	}
	for base, stagedDir := range staged {
		mnt, ok := mounts[base]
		if !ok {
			return fmt.Errorf("engine: restore swap: volume %q not found in skeleton", base)
		}
		if err := swapTree(mnt, stagedDir); err != nil {
			return fmt.Errorf("engine: restore swap: %s: %w", base, err)
		}
	}
	return nil
}

// swapTree replaces the contents of mountpoint with the staged tree's
// entries. The mountpoint directory itself is kept: it is the volume's
// _data dir, whose owner (the deployment's id-map base, A1), mode and
// XFS project id (the volume quota) were set up by the skeleton.
// Renaming a freshly created staging dir over it would lose all three
// (the restored container could no longer write its own volume, and
// the quota would stop applying), so the entries are moved in instead.
//
// The Restorer stages INSIDE the mountpoint (see Restorer.stageVolumes)
// so every move is a same-directory-tree rename that stays within the
// volume's project (XFS refuses renames across project ids with
// EXDEV). The skeleton volume is empty and no container exists yet, so
// clearing it first is safe; staged may also live elsewhere on the same
// filesystem.
func swapTree(mountpoint, staged string) error {
	mp := filepath.Clean(mountpoint)
	st := filepath.Clean(staged)
	old, err := os.ReadDir(mp)
	if err != nil {
		return err
	}
	for _, en := range old {
		p := filepath.Join(mp, en.Name())
		if p == st {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	ents, err := os.ReadDir(st)
	if err != nil {
		return err
	}
	for _, en := range ents {
		if err := os.Rename(filepath.Join(st, en.Name()), filepath.Join(mp, en.Name())); err != nil {
			return err
		}
	}
	return os.RemoveAll(st)
}

// backupSecretsFile is the portable secrets part (the plaintext of
// secrets.json.enc) written by BackupSecrets and consumed by
// ResealSecrets.
type backupSecretsFile struct {
	EnvSecret    map[string]string   `json:"env_secret,omitempty"`
	RegistryAuth []backupRegistryEnt `json:"registry_auth,omitempty"`
}

// backupRegistryEnt is one registry credential in the secrets part.
type backupRegistryEnt struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// ResealSecrets re-encrypts the restored secrets for this agent: each
// plaintext value is sealed to the agent's own encryption key with the
// NEW deployment's AADs and wrapped at rest, exactly like the create
// pipeline stores secrets (guide §16.6: "stored encrypted at rest for
// this agent"). It runs after the skeleton exists and before the build
// phase, so BuildStack opens working values.
func (r *RestoreEngine) ResealSecrets(ctx context.Context, depID string, secrets []byte) error {
	e := r.e
	if e.deps.EncPub == nil {
		return errors.New("engine: restore reseal: agent encryption key not wired")
	}
	var file backupSecretsFile
	if len(secrets) > 0 {
		if err := json.Unmarshal(secrets, &file); err != nil {
			return fmt.Errorf("engine: restore reseal: invalid secrets part: %w", err)
		}
	}

	envSV, err := r.sealForAgent(file.EnvSecret, seal.AADEnvSecret(depID))
	if err != nil {
		return fmt.Errorf("engine: restore reseal: env_secret: %w", err)
	}
	regs := make([]apitypes.RegistryAuth, 0, len(file.RegistryAuth))
	for _, ent := range file.RegistryAuth {
		payload, err := json.Marshal(map[string]string{
			"username": ent.Username,
			"password": ent.Password,
		})
		if err != nil {
			return err
		}
		plain, err := seal.Seal(e.deps.EncPub, payload, seal.AADRegistryAuth(depID, normalizeRegistry(ent.Server)), e.deps.Rand)
		if err != nil {
			return fmt.Errorf("engine: restore reseal: registry %s: %w", ent.Server, err)
		}
		blob, err := e.encryptAtRest(plain)
		if err != nil {
			return err
		}
		regs = append(regs, apitypes.RegistryAuth{Server: ent.Server, Sealed: blob})
	}

	return e.deps.Store.UpdateDeployment(ctx, depID, func(d *state.Deployment) {
		var spec apitypes.DeploymentRequest
		if err := json.Unmarshal(d.SpecJSON, &spec); err != nil {
			return // invisible here; loadSpec reports on the next read
		}
		if file.EnvSecret != nil {
			spec.EnvSecret = &apitypes.EnvSecret{Sealed: envSV}
		}
		spec.RegistryAuth = regs
		d.SpecJSON = mustJSON(spec)
	})
}

// sealForAgent seals a plaintext key/value object to the agent's own
// public key, wrapped at rest.
func (r *RestoreEngine) sealForAgent(plain map[string]string, aad []byte) (apitypes.SealedValue, error) {
	if plain == nil {
		return apitypes.SealedValue{}, nil
	}
	payload, err := json.Marshal(plain)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	sv, err := seal.Seal(r.e.deps.EncPub, payload, aad, r.e.deps.Rand)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	return r.e.encryptAtRest(sv)
}

// BuildStack completes the restore: it applies the overrides to the
// stored spec, then runs the create pipeline's side-effect steps —
// admission, image resolution (pull + digest pin), secret objects,
// containers, firewall — and starts the stack when the restore asked
// for it, hooks included (guide §16.6 steps 9-11). Revalidation runs
// against the spec AS OVERRIDDEN, so a restore honours the same policy
// checks as a create. On any error the Restorer calls DeleteSkeleton,
// so a failed build leaves nothing behind.
func (r *RestoreEngine) BuildStack(ctx context.Context, depID string, start bool, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error) {
	e := r.e
	if err := r.applyOverrides(ctx, depID, overrides); err != nil {
		return nil, err
	}
	br := &run{e: e, ctx: ctx, depID: depID, willRun: start}
	defer br.releaseImages()
	if err := e.loadLifecycle(ctx, br); err != nil {
		return nil, fmt.Errorf("engine: restore build: %w", err)
	}
	// The steps below need the opened plaintexts and the same request
	// and policy checks the create pipeline runs after overrides.
	if err := validateRequest(br.req); err != nil {
		return nil, fmt.Errorf("engine: restore build: %w", err)
	}
	if vs := e.policyViolations(ctx, br.req, br.project); len(vs) > 0 {
		return nil, fmt.Errorf("engine: restore build: %w", compose.ToAPIError(vs))
	}
	if br.req.EnvSecret != nil {
		plain, err := e.openEnvSecret(br)
		if err != nil {
			return nil, err
		}
		br.envSecretPlain = plain
	}
	if err := e.openRegistryAuth(br); err != nil {
		return nil, err
	}

	pipeline := []struct {
		name string
		fn   func(context.Context, *run) error
	}{
		{"admit", e.stepAdmit},
		{"ports", func(ctx context.Context, br *run) error {
			// stepPersist allocates r.ports in the create pipeline; for
			// a restored deployment the skeleton kept the allocations,
			// so rebuild the view realPlan expects from the allocator.
			allocs, err := e.deps.Ports.ForDeployment(ctx, br.depID)
			if err != nil {
				return err
			}
			ports := make(map[translate.PortKey]int, len(allocs))
			for k, hp := range allocs {
				ports[translate.PortKey{Service: k.Service, Port: k.ContainerPort, Proto: k.Protocol}] = hp
			}
			br.ports = ports
			return nil
		}},
		{"resolve_images", e.stepResolveImages},
		{"secrets", e.stepSecrets},
		{"containers", func(ctx context.Context, r *run) error {
			r.containerIDs = make(map[string]string, len(r.plan.Containers))
			for _, cp := range r.plan.Containers {
				id, err := e.deps.Podman.CreateContainer(ctx, cp.Spec)
				if err != nil {
					return err
				}
				r.containerIDs[cp.Service] = id
			}
			return nil
		}},
		{"firewall", e.stepFirewall},
	}
	for _, s := range pipeline {
		if err := s.fn(ctx, br); err != nil {
			return nil, fmt.Errorf("engine: restore build: %s: %w", s.name, err)
		}
	}
	if start {
		if err := e.startTargets(ctx, br, ""); err != nil {
			return nil, fmt.Errorf("engine: restore build: start: %w", err)
		}
		if err := e.startHooks(ctx, br, ""); err != nil {
			return nil, fmt.Errorf("engine: restore build: hooks: %w", err)
		}
	}
	if err := e.stepFinalize(ctx, br); err != nil {
		return nil, fmt.Errorf("engine: restore build: finalize: %w", err)
	}
	e.emitCreated(ctx, br)
	// stepFinalize's result embeds post_deploy output as a generic map
	// when hooks ran (resultWithHooks); the restore result is the plain
	// deployment object (guide §16.6: it carries the new ports).
	dep, ok := br.result.(apitypes.Deployment)
	if !ok {
		final := apitypes.StateStopped
		if start {
			final = apitypes.StateRunning
		}
		dep = e.buildResult(br, final)
	}
	return &dep, nil
}

// applyOverrides merges the restore overrides into the stored spec
// (hostnames and resources replace, env merges per key; guide §16.6).
// Secret fields are never touched here — ResealSecrets owns them.
func (r *RestoreEngine) applyOverrides(ctx context.Context, depID string, overrides *apitypes.RestoreOverrides) error {
	if overrides == nil {
		return nil
	}
	return r.e.deps.Store.UpdateDeployment(ctx, depID, func(d *state.Deployment) {
		var spec apitypes.DeploymentRequest
		if err := json.Unmarshal(d.SpecJSON, &spec); err != nil {
			return
		}
		if overrides.Hostnames != nil {
			spec.Hostnames = overrides.Hostnames
		}
		if overrides.Resources != nil {
			spec.Resources = overrides.Resources
		}
		if spec.Env == nil {
			spec.Env = map[string]string{}
		}
		for k, v := range overrides.Env {
			spec.Env[k] = v
		}
		d.SpecJSON = mustJSON(spec)
		d.HostnamesJSON = mustJSON(spec.Hostnames)
	})
}

// DeleteSkeleton tears down everything a restore created, for the
// failure path (guide §16.6: "a failure at any step removes the new
// deployment and everything it created"). It is the abandon-create
// rollback plus the row removal.
func (r *RestoreEngine) DeleteSkeleton(ctx context.Context, depID string) error {
	e := r.e
	tr := &run{e: e, ctx: ctx, depID: depID}
	if err := e.loadLifecycle(ctx, tr); err != nil {
		// The row may already be gone or unreadable; the label-based
		// rollback below is still correct with an empty plan.
		e.deps.Log.Debug("restore teardown: load", "deployment", depID, "err", err)
	}
	if err := e.rollback(ctx, tr); err != nil {
		e.deps.Log.Error("restore teardown rollback", "deployment", depID, "err", err)
	}
	return e.deps.Store.DeleteDeployment(ctx, depID)
}

// Lock takes the engine's per-deployment lock (the one every lifecycle
// operation holds) for the duration of a restore; the reconciler skips
// locked deployments (task 31), so it never acts on a half-built
// restore.
func (r *RestoreEngine) Lock(depID string) func() {
	r.e.locks.Lock(depID)
	return func() { r.e.locks.Unlock(depID) }
}

// VolumeMounts returns the deployment's managed volume mountpoints
// keyed by volume base name. It backs CreateSkeleton's mounts result,
// the swap, and the backup orchestrator's volume readers.
func (e *Engine) VolumeMounts(ctx context.Context, depID string) (map[string]string, error) {
	vols, err := e.deps.Podman.ListVolumes(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(vols))
	for _, v := range vols {
		if v.Labels == nil || v.Labels[managedLabel] != "true" || v.Labels[deploymentLabel] != depID {
			continue
		}
		out[volumeBaseName(depID, v.Name)] = v.Mountpoint
	}
	return out, nil
}

// BackupSpec returns the stored normalized spec with the secret fields
// scrubbed, for the backup's spec part (guide §16.6): the at-rest forms
// are bound to this host's data key and the CP-sealed forms to this
// agent and the source deployment, so neither travels. The restored
// secrets come from the portable secrets part instead.
func (e *Engine) BackupSpec(ctx context.Context, depID string) ([]byte, error) {
	dep, err := e.deps.Store.GetDeployment(ctx, depID)
	if err != nil {
		return nil, err
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return nil, fmt.Errorf("engine: backup spec: %w", err)
	}
	spec.EnvSecret = nil
	spec.RegistryAuth = nil
	return json.Marshal(spec)
}

// BackupSecrets returns the deployment's secrets as portable plaintext
// JSON — the secrets part format above (guide §16.6). The agent opens
// its own values with its own key; the plaintext is protected by the
// backup's own encryption and resealed to the destination agent on
// restore.
func (e *Engine) BackupSecrets(ctx context.Context, depID string) ([]byte, error) {
	spec, err := e.loadSpec(ctx, depID)
	if err != nil {
		return nil, err
	}
	out := backupSecretsFile{}
	if spec.EnvSecret != nil {
		plain, err := e.deps.Sealer.Open(spec.EnvSecret.Sealed, seal.AADEnvSecret(depID))
		if err != nil {
			return nil, fmt.Errorf("engine: backup secrets: env_secret: %w", err)
		}
		var m map[string]string
		if err := json.Unmarshal(plain, &m); err != nil {
			clear(plain)
			return nil, fmt.Errorf("engine: backup secrets: env_secret: %w", err)
		}
		clear(plain)
		out.EnvSecret = m
	}
	for _, entry := range spec.RegistryAuth {
		server := normalizeRegistry(entry.Server)
		plain, err := e.deps.Sealer.Open(entry.Sealed, seal.AADRegistryAuth(depID, server))
		if err != nil {
			return nil, fmt.Errorf("engine: backup secrets: registry %s: %w", server, err)
		}
		var creds map[string]string
		if err := json.Unmarshal(plain, &creds); err != nil {
			clear(plain)
			return nil, fmt.Errorf("engine: backup secrets: registry %s: %w", server, err)
		}
		clear(plain)
		out.RegistryAuth = append(out.RegistryAuth, backupRegistryEnt{
			Server:   entry.Server,
			Username: creds["username"],
			Password: creds["password"],
		})
	}
	return json.Marshal(out)
}

var _ backup.RestoreEngine = (*RestoreEngine)(nil)
