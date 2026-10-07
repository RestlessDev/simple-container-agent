// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/reconcile"
	"github.com/RestlessDev/simple-container-agent/internal/selfupdate"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Upgrader drives a self-update as an agent.upgrade operation (task 46).
// It wraps the selfupdate package with the app's real seams: the version
// source, the reconciler drain, the ops service for in-flight counting, a
// systemd restart, and the pinned-host download client.
type Upgrader struct {
	Ops        *ops.Service
	Reconciler Drainer
	Clk        sys.Clock
	Log        *slog.Logger
	Run        sys.Runner
	BinDir     string
	StagingDir string
	// Restart restarts the scagent.service via systemd. If nil, a
	// "systemctl restart scagent" is used.
	Restart func(ctx context.Context) error
	// RestartAfterSwap controls whether a systemd restart is issued; only
	// tests set this to false. Default true.
	RestartAfterSwap bool
	// DrainTimeout bounds waiting for in-flight ops (default 60s).
	DrainTimeout time.Duration
	// HTTP client for the tarball download (nil → pinned-host default).
	HTTP *http.Client
	// ExtraKeys are additional operator-approved release public keys.
	ExtraKeys [][]byte
}

// upgradeRunner adapts the app seams to selfupdate.Runner.
type upgradeRunner struct{ u *Upgrader }

// Drainer pauses/resumes the reconciler around the binary swap.
type Drainer interface {
	SetPaused(paused bool)
	Paused() bool
}

// compile-time check: reconcile.Reconciler satisfies Drainer.
var _ Drainer = (*reconcile.Reconciler)(nil)

func (r upgradeRunner) CurrentVersion() string {
	if version.Version == "dev" {
		return "dev"
	}
	return version.Version
}

func (r upgradeRunner) SetDraining(ctx context.Context, draining bool) error {
	// Pause the reconciler so it does not mutate container state while
	// the binary is swapped; resuming is a no-op risk (a restart follows).
	r.u.Reconciler.SetPaused(draining)
	return nil
}

func (r upgradeRunner) InFlightOps(ctx context.Context) (int, error) {
	lst, err := r.u.Ops.ListUnfinished(ctx)
	if err != nil {
		return 0, err
	}
	return len(lst), nil
}

func (r upgradeRunner) Restart(ctx context.Context) error {
	if r.u.Restart != nil {
		return r.u.Restart(ctx)
	}
	_, err := r.u.Run.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"restart", "scagent"}})
	return err
}

func (r upgradeRunner) Health(ctx context.Context) bool { return true }

// Upgrade validates synchronously (returning a coded 400 for a bad
// field) and starts an agent.upgrade operation (guide §10.7 / §18.1),
// returning it so the handler answers 202 + Location.
func (u *Upgrader) Upgrade(ctx context.Context, req apitypes.UpgradeRequest) (apitypes.Operation, error) {
	sreq := pubReq(req)
	up := u.newUpdater()
	if err := up.Validate(sreq); err != nil {
		return apitypes.Operation{}, mapValidationError(err)
	}
	// Reject overlapping upgrades (guide §10.7: 409 operation_in_progress).
	if _, running, err := u.Ops.InFlight(ctx, ""); err != nil {
		return apitypes.Operation{}, err
	} else if running {
		return apitypes.Operation{}, apierr.NewCode(apierr.OperationInProgress, "an upgrade is already running")
	}
	op, err := u.Ops.Start(ctx, "", apitypes.OpAgentUpgrade,
		"verify", "download", "install", "drain", "swap", "restart")
	if err != nil {
		return apitypes.Operation{}, err
	}
	go u.run(ctx, op.ID, up, sreq)
	return op, nil
}

func (u *Upgrader) newUpdater() *selfupdate.Updater {
	drainTimeout := u.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = 60 * time.Second
	}
	return &selfupdate.Updater{
		Runner:              upgradeRunner{u},
		Run:                 u.Run.Run,
		BinDir:              u.BinDir,
		StagingDir:          u.StagingDir,
		HTTP:                u.HTTP,
		WaitInFlightTimeout: drainTimeout,
		RestartAfterSwap:    u.RestartAfterSwap,
		RestartFn:           u.Restart,
		ExtraKeys:           u.ExtraKeys,
	}
}

func (u *Upgrader) run(ctx context.Context, opID string, up *selfupdate.Updater, req selfupdate.Request) {
	res, err := up.Update(ctx, req)
	if err != nil {
		if res != nil && res.RolledBack {
			_ = u.Ops.FailWithResult(ctx, opID, err, map[string]any{"rolled_back": true})
			return
		}
		_ = u.Ops.Fail(ctx, opID, err)
		return
	}
	_ = u.Ops.Succeed(ctx, opID, res)
}

// pubReq maps the API request to the selfupdate request type.
func pubReq(req apitypes.UpgradeRequest) selfupdate.Request {
	return selfupdate.Request{
		Version:        req.Version,
		URL:            req.URL,
		SHA256:         req.SHA256,
		Signature:      req.Signature,
		AllowDowngrade: req.AllowDowngrade,
	}
}

// mapValidationError turns a selfupdate.ErrInvalidRequest into a coded
// 400 with the offending parameter in details.
func mapValidationError(err error) error {
	var inv *selfupdate.ErrInvalidRequest
	if errors.As(err, &inv) {
		e := apierr.NewCode(apierr.InvalidRequest, inv.Error())
		if inv.Parameter != "" {
			e = e.WithDetails("parameter", inv.Parameter)
		}
		return e
	}
	return err
}
