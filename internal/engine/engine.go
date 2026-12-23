// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/quota"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Engine runs deployment operations.
type Engine struct {
	deps    Deps
	baseCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	locks   *keyedMutex
	images  imageHolds
}

// Deps is everything the engine needs. Sealer opens sealed values with
// the agent's encryption key; AtRest is the local data-key cipher for
// secrets at rest; FirewallSync is implemented by task 29.
type Deps struct {
	Store  *state.Store
	Podman podman.Client
	Ops    *ops.Service
	Ports  *ports.Allocator
	Cap    *capacity.Ledger
	Sealer Opener
	AtRest *atrest.Box
	// EncPub is the agent's X25519 encryption public key. The restore
	// reseal path seals the portable backup secrets to it, so restore
	// never needs the CP to re-seal secrets for the new deployment.
	EncPub   []byte
	Clock    sys.Clock
	Rand     io.Reader
	Cfg      config.Config
	Quota    quota.Manager
	Firewall FirewallSync
	// Features gates the overlay requests that relax confinement
	// (nested profile, allow_setuid); nil = all off.
	Features FeatureGate
	// BuilderAppArmorProfile is the AppArmor profile of builder services
	// ("" on hosts without AppArmor).
	BuilderAppArmorProfile string
	Log                    *slog.Logger
}

// Opener opens a sealed value with the agent's encryption key.
type Opener interface {
	Open(sv apitypes.SealedValue, aad []byte) ([]byte, error)
}

// FirewallSync applies the firewall model for the current deployments
// (task 29). It runs after containers exist and before start.
type FirewallSync interface {
	Apply(ctx context.Context) error
}

// New creates an engine. Operations run on a context derived from the
// engine's own base context, so HTTP request cancellation never kills
// them; Shutdown cancels the base context and waits.
func New(d Deps) *Engine {
	if d.Log == nil {
		d.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{deps: d, baseCtx: ctx, cancel: cancel, locks: newKeyedMutex()}
}

// Wait blocks until every background operation has finished (tests and
// shutdown).
func (e *Engine) Wait() { e.wg.Wait() }

// Locked reports whether a per-deployment operation is in flight for id
// (the reconciler skips locked deployments, task 31).
func (e *Engine) Locked(id string) bool { return e.locks.Locked(id) }

// Shutdown cancels the base context and waits for running operations.
func (e *Engine) Shutdown(ctx context.Context) {
	e.cancel()
	e.wg.Wait()
}

// Create starts the create pipeline for req and returns the operation
// immediately; the work runs on a background goroutine. A request
// carrying restore_from never reaches Create (task 25 routes it to the
// restore handler); Create rejects it defensively.
func (e *Engine) Create(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
	if req.RestoreFrom != nil {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"restore_from is not allowed on create")
	}
	if !apitypes.IDPattern.MatchString(req.DeploymentID) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}

	// Idempotency and duplicate detection at the engine level: the same
	// id with the same spec hash returns the existing operation; a
	// different spec is 409 deployment_exists; a failed deployment
	// re-runs the pipeline.
	hash, err := specHash(req)
	if err != nil {
		return apitypes.Operation{}, err
	}
	dep, err := e.deps.Store.GetDeployment(ctx, req.DeploymentID)
	if err == nil {
		if dep.SpecHash != hash {
			return apitypes.Operation{}, apierr.NewCode(apierr.DeploymentExists,
				"deployment already exists with a different spec").
				WithDetails("deployment_id", req.DeploymentID)
		}
		if opID, ok, err := e.deps.Ops.InFlight(ctx, req.DeploymentID); err == nil && ok {
			if op, err := e.deps.Store.GetOperation(ctx, opID); err == nil {
				return opsToAPI(op), nil
			}
		}
		if dep.State != apitypes.StateFailed {
			if op, err := e.lastOperation(ctx, req.DeploymentID); err == nil {
				return op, nil
			}
		}
	} else if !errors.Is(err, state.ErrNotFound) {
		return apitypes.Operation{}, err
	}

	op, err := e.deps.Ops.Start(ctx, req.DeploymentID, apitypes.OpDeploymentCreate, createSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.runCreate(op.ID, req, hash)
	}()
	return op, nil
}

// lastOperation returns the most recent operation of a deployment, or
// state.ErrNotFound when none exists.
func (e *Engine) lastOperation(ctx context.Context, depID string) (apitypes.Operation, error) {
	ops, err := e.deps.Store.ListOperations(ctx, depID)
	if err != nil {
		return apitypes.Operation{}, err
	}
	if len(ops) == 0 {
		return apitypes.Operation{}, state.ErrNotFound
	}
	return opsToAPI(ops[len(ops)-1]), nil
}
