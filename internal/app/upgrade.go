// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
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
	// AllowedHosts overrides the download/redirect host allowlist
	// (test mirrors; defaults to github.com/githubusercontent.com).
	AllowedHosts []string
	// AllowInsecureEndpoint relaxes the https-only download rule for
	// test servers / local mirrors. Never enable in production.
	AllowInsecureEndpoint bool
	// ExtraKeys are additional operator-approved release public keys.
	ExtraKeys [][]byte
	// JournalPath overrides the upgrade journal location. Defaults to
	// <StagingDir>/upgrade-journal.json; production must set it, because the
	// journal has to survive a service restart.
	JournalPath string
}

// upgradeRunner adapts the app seams to selfupdate.Runner for one
// agent.upgrade operation.
type upgradeRunner struct {
	u    *Upgrader
	opID string
}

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
	n := 0
	for _, op := range lst {
		if op.ID != r.opID { // the upgrade must not wait for itself
			n++
		}
	}
	return n, nil
}

func (r upgradeRunner) Restart(ctx context.Context) error {
	if r.u.Restart != nil {
		return r.u.Restart(ctx)
	}
	// systemctl runs in the agent's own cgroup, so the restart it asks for
	// also kills it. --no-block narrows that window but does not close it:
	// being killed by a signal (exit -1) means the restart is under way.
	res, err := r.u.Run.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"--no-block", "restart", "scagent"}})
	if err != nil {
		return err
	}
	if res.ExitCode > 0 {
		return fmt.Errorf("systemctl restart scagent: exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

func (r upgradeRunner) Health(ctx context.Context) bool { return true }

// Upgrade validates synchronously (returning a coded 400 for a bad
// field or a release signature that does not verify) and starts an
// agent.upgrade operation (guide §10.7 / §18.1), returning it so the
// handler answers 202 + Location.
func (u *Upgrader) Upgrade(ctx context.Context, req apitypes.UpgradeRequest) (apitypes.Operation, error) {
	sreq := pubReq(req)
	up := u.newUpdater("")
	if err := up.Validate(sreq); err != nil {
		return apitypes.Operation{}, mapValidationError(err)
	}
	// The release signature is part of the synchronous contract: an
	// upgrade whose signature does not verify against the embedded or an
	// operator-approved key is a 400 invalid_request (parameter
	// "signature") before any operation starts or anything is downloaded.
	if err := up.VerifySignature(sreq); err != nil {
		return apitypes.Operation{}, mapValidationError(
			&selfupdate.ErrInvalidRequest{Parameter: "signature", Reason: err.Error()})
	}
	// Reject overlapping upgrades (guide §10.7: 409 operation_in_progress).
	if _, running, err := u.Ops.InFlightKind(ctx, apitypes.OpAgentUpgrade); err != nil {
		return apitypes.Operation{}, err
	} else if running {
		return apitypes.Operation{}, apierr.NewCode(apierr.OperationInProgress, "an upgrade is already running")
	}
	op, err := u.Ops.Start(ctx, "", apitypes.OpAgentUpgrade,
		"verify", "download", "install", "drain", "swap", "restart")
	if err != nil {
		return apitypes.Operation{}, err
	}
	// Journal the operation across the systemd restart so whichever
	// process ends up running after the binary swap can complete it
	// (task 46).
	if err := writeUpgradeJournal(u.journalPath(), upgradeJournal{
		OpID: op.ID, From: u.versionFrom(), To: sreq.Version,
	}); err != nil {
		u.fail(ctx, op.ID, err)
		return apitypes.Operation{}, fmt.Errorf("app: upgrade journal: %w", err)
	}
	// The upgrade op outlives the HTTP request (202 accepted); a detached
	// context keeps the binary swap and its terminal op write alive after
	// the handler returns (same class as the backup op fix).
	go u.run(context.WithoutCancel(ctx), op.ID, u.newUpdater(op.ID), sreq)
	return op, nil
}

// newUpdater builds the updater for operation opID (empty when only the
// synchronous checks are needed).
func (u *Upgrader) newUpdater(opID string) *selfupdate.Updater {
	drainTimeout := u.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = 60 * time.Second
	}
	return &selfupdate.Updater{
		Runner:                upgradeRunner{u: u, opID: opID},
		Run:                   u.Run.Run,
		BinDir:                u.BinDir,
		StagingDir:            u.StagingDir,
		HTTP:                  u.HTTP,
		AllowedHosts:          u.AllowedHosts,
		AllowInsecureEndpoint: u.AllowInsecureEndpoint,
		WaitInFlightTimeout:   drainTimeout,
		RestartAfterSwap:      u.RestartAfterSwap,
		RestartFn:             u.Restart,
		ExtraKeys:             u.ExtraKeys,
		// Recorded before the restart: a successor that finds the old
		// version running can then tell "rolled back" from "never swapped"
		// (task 46).
		OnSwapped: func() error { return setJournalSwapped(u.journalPath(), opID) },
	}
}

// versionFrom returns the currently running agent version for the
// upgrade bookkeeping. The production runner reports version.Version
// (see upgradeRunner); tests share the same convention.
func (u *Upgrader) versionFrom() string {
	return version.Version
}

// fail records a failed upgrade. The operation only carries the public
// error ("internal error" for an unknown cause), so the cause is logged.
func (u *Upgrader) fail(ctx context.Context, opID string, cause error) {
	if u.Log != nil {
		u.Log.Error("agent upgrade failed", "op", opID, "err", cause)
	}
	if err := u.Ops.Fail(ctx, opID, cause); err != nil && u.Log != nil {
		u.Log.Error("ops fail", "op", opID, "err", err)
	}
}

func (u *Upgrader) run(ctx context.Context, opID string, up *selfupdate.Updater, req selfupdate.Request) {
	res, err := up.Update(ctx, req)
	if err != nil {
		u.fail(ctx, opID, err)
		_ = clearUpgradeJournal(u.journalPath(), opID)
		return
	}
	if up.RestartAfterSwap || up.RestartFn != nil {
		// The restart is only queued. Whether the upgrade worked is for
		// the process that comes up next to say (recoverUpgrade), so the
		// operation and its journal stay open.
		if u.Log != nil {
			u.Log.Info("agent binary swapped; restarting", "op", opID, "from", res.From, "to", res.To)
		}
		return
	}
	_ = u.Ops.Succeed(ctx, opID, res)
	_ = clearUpgradeJournal(u.journalPath(), opID)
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
