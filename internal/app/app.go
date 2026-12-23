// SPDX-License-Identifier: Apache-2.0

// Package app assembles every component into the running agent
// (task 38): the exact startup order, graceful shutdown, and the
// decommissioner. The production wiring (New) builds the concrete
// components; the App itself depends on narrow interfaces so the
// startup order is testable with fakes that record calls.
package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
)

// Exit codes (task 38): 0 ok, 1 general, 2 usage, 3 not registered,
// 4 config invalid, 5 identity mismatch.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitUnreg    = 3
	ExitConfig   = 4
	ExitMismatch = 5
)

// ErrNotRegistered is returned by Start when the agent has no
// registration; run maps it to exit code 3.
var ErrNotRegistered = errors.New("app: not registered")

// ErrIdentityMismatch is returned by Start when the host ids differ
// from the ones recorded at registration (cloned VM, guide §5.5); run
// maps it to exit code 5.
var ErrIdentityMismatch = errors.New("app: identity_mismatch")

// Component interfaces. Each is satisfied by the production
// implementation; tests use fakes that record calls.

// PodmanPinger is the podman connectivity check (startup step 3).
type PodmanPinger interface {
	Ping(ctx context.Context) error
}

// FleetConfig applies the persisted last-good bundle at startup
// (startup step 4). A registered agent with no stored bundle proceeds
// with empty groups (default deny).
type FleetConfig interface {
	ApplyStored(ctx context.Context) error
}

// FirewallApplier applies the firewall model (startup step 5; fail
// closed: the API listener never opens if this fails).
type FirewallApplier interface {
	Apply(ctx context.Context) error
}

// WireGuardManager brings the tunnel up (startup step 6; skipped in
// direct mode) and down (decommission).
type WireGuardManager interface {
	Up(ctx context.Context) error
	Down(ctx context.Context) error
	Status(ctx context.Context) (wireguard.Status, error)
}

// QuotaChecker reports whether disk quotas are supported (startup
// step 7; a negative answer degrades but does not stop the agent).
type QuotaChecker interface {
	Supported(ctx context.Context) (bool, string)
}

// EngineService is the deployment engine; the app only shuts it down.
type EngineService interface {
	Shutdown(ctx context.Context)
}

// ReconcilerService runs the reconcile loop; its startup pass is what
// (re)opens published ports, so it starts only after the fleet config
// and firewall are applied (startup step 10).
type ReconcilerService interface {
	Run(ctx context.Context)
}

// MetricsCollector is a background metrics sampler (host, container).
type MetricsCollector interface {
	Run(ctx context.Context)
}

// WebhookSender delivers events to the CP webhook URL.
type WebhookSender interface {
	Run(ctx context.Context)
}

// Heartbeater sends periodic heartbeats to the CP.
type Heartbeater interface {
	Run(ctx context.Context)
}

// ConfigPuller pulls the fleet config from the CP in the background;
// nothing waits for the network at startup.
type ConfigPuller interface {
	Run(ctx context.Context)
}

// MetricsPusher pushes metrics batches to the CP when metrics_url is
// set.
type MetricsPusher interface {
	Run(ctx context.Context)
}

// APIServer serves the /v1 API. The production implementation is
// *apiserver.Server.
type APIServer interface {
	Serve(ctx context.Context, ln net.Listener) error
	Shutdown(ctx context.Context) error
}

// Deps is everything the app wires.
type Deps struct {
	Cfg      config.Config
	Log      *slog.Logger
	Clock    sys.Clock
	Rnd      io.Reader
	Store    *state.Store
	Identity *identity.Identity
	Reg      *register.IdentityStore
	// IDSource reads the current host ids for the clone-safety check
	// (guide §5.5); production uses identity.RealIDSource{}.
	IDSource identity.IDSource

	Podman      PodmanPinger
	Fleet       FleetConfig
	Firewall    FirewallApplier
	WG          WireGuardManager
	Quota       QuotaChecker
	Engine      EngineService
	Reconciler  ReconcilerService
	HostMetrics MetricsCollector
	ContMetrics MetricsCollector
	Bus         *events.Bus
	Webhooks    WebhookSender
	Heartbeat   Heartbeater
	ConfigPull  ConfigPuller
	MetricsPush MetricsPusher
	// Backups runs the per-deployment backup schedule (guide §16.4);
	// nil skips it.
	Backups interface{ Run(context.Context) }
	// DiskWatch emits host.disk_low and prunes images under disk
	// pressure (guide §14.4); nil skips it.
	DiskWatch interface{ Run(context.Context) }
	// HostRestart plans restarts of the host for updates (guide §18.6) and
	// Housekeeping prunes the state database; nil skips them.
	HostRestart  interface{ Run(context.Context) }
	Housekeeping interface{ Run(context.Context) }
	Server       APIServer

	// RecoverUpgrade finishes an interrupted agent.upgrade operation in
	// the process that restarts after the binary swap (task 46). It runs
	// after the healthy-start steps; nil skips it (unit tests).
	RecoverUpgrade func(ctx context.Context) error
	// FailInterruptedOps closes the operations a previous process left
	// pending or running. It runs after RecoverUpgrade (which may still
	// complete one) and before anything can start a new operation; nil
	// skips it (unit tests).
	FailInterruptedOps func(ctx context.Context) error

	// Notify sends a systemd readiness notification (sd_notify); nil
	// disables it (tests, non-systemd runs).
	Notify func(state string) error
	// HUP carries SIGHUP; the app reloads the log level only.
	HUP <-chan os.Signal
	// Level is the dynamic log level (SIGHUP reloads it).
	Level *slog.LevelVar
	// ListenAddr overrides the derived API listen address (tests).
	ListenAddr string
	// DirectMode skips the WireGuard Up step and listens on
	// Cfg.Agent.Listen instead of the tunnel IP.
	DirectMode bool
	// Runner executes host commands (doctor checks); production uses
	// &sys.ExecRunner{}.
	Runner sys.Runner
	// Disk reports the free disk percent (doctor check); production
	// uses the hostInfo.
	Disk DiskProbe
}

// DiskProbe reports the free disk percent of the data directory.
type DiskProbe interface {
	FreePercent(ctx context.Context) (float64, error)
}

// App is the running agent.
type App struct {
	deps Deps
	log  *slog.Logger

	mu      sync.Mutex
	cancel  context.CancelFunc // cancels the background loops
	ln      net.Listener       // the API listener (tests)
	started bool               // Start reached the listener step
	wg      sync.WaitGroup
}

// New builds an App from its dependencies. The production wiring is
// NewProduction (wire.go); tests construct the App directly with
// fakes.
func New(d Deps) *App {
	if d.Log == nil {
		d.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if d.Clock == nil {
		d.Clock = sys.RealClock{}
	}
	if d.Rnd == nil {
		d.Rnd = rand.Reader
	}
	if d.IDSource == nil {
		d.IDSource = identity.RealIDSource{}
	}
	return &App{deps: d, log: d.Log}
}

// Start runs the startup order (task 38):
//
//  1. config + slog (done by the caller)
//  2. state DB, identity, registered check (exit 3), clone-safety
//     check (exit 5)
//  3. podman ping (retry up to 60 s)
//  4. apply the stored fleet config (last good; nothing waits for the
//     network)
//  5. firewall apply (fail closed)
//  6. wireguard up (skipped in direct mode)
//  7. quota supported check (degrade, do not stop)
//  8. start the background loops: metrics collectors, webhook sender,
//     heartbeat, config puller, metrics pusher
//  9. API listener (ListenWithRetry)
//  10. sd_notify READY=1 and the reconciler startup pass concurrently
//
// Start returns ErrNotRegistered (exit 3) or ErrIdentityMismatch
// (exit 5) before anything else starts.
func (a *App) Start(ctx context.Context) error {
	// Step 2: registered + clone-safety.
	if err := a.stepRegistered(ctx); err != nil {
		return err
	}
	// Step 3: podman ping with retry.
	if err := a.stepPodman(ctx); err != nil {
		return err
	}
	// Step 4: apply the stored fleet config.
	if err := a.deps.Fleet.ApplyStored(ctx); err != nil {
		return fmt.Errorf("app: apply stored fleet config: %w", err)
	}
	// Step 5: firewall (fail closed).
	if err := a.deps.Firewall.Apply(ctx); err != nil {
		return fmt.Errorf("app: firewall apply: %w", err)
	}
	// Step 6: wireguard up (skipped in direct mode).
	if !a.deps.DirectMode {
		if err := a.deps.WG.Up(ctx); err != nil {
			return fmt.Errorf("app: wireguard up: %w", err)
		}
	}
	// Step 7: quota supported check (degrade, do not stop).
	if ok, why := a.deps.Quota.Supported(ctx); !ok {
		a.log.Warn("quota not supported; deployments without disk quotas will fail", "reason", why)
	}
	// Step 7b: finish an interrupted agent.upgrade operation if this
	// process is the one the binary swap started (task 46). It only runs
	// after the state DB, podman and firewall steps above succeeded, so
	// "mark succeeded" is the self-tested-healthy verdict. Best-effort:
	// a failure here must not take the agent down (the operation stays
	// visible and can be retried).
	if a.deps.RecoverUpgrade != nil {
		if err := a.deps.RecoverUpgrade(ctx); err != nil {
			a.log.Error("upgrade recovery", "err", err)
		}
	}
	// Step 7c: close what else the previous process left unfinished.
	// Best-effort for the same reason.
	if a.deps.FailInterruptedOps != nil {
		if err := a.deps.FailInterruptedOps(ctx); err != nil {
			a.log.Error("close interrupted operations", "err", err)
		}
	}
	// Step 8: background loops.
	loopCtx, cancel := context.WithCancel(ctx)
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()
	a.startLoop(loopCtx, a.deps.HostMetrics, "host metrics")
	a.startLoop(loopCtx, a.deps.ContMetrics, "container metrics")
	a.startLoop(loopCtx, a.deps.Webhooks, "webhook sender")
	a.startLoop(loopCtx, a.deps.Heartbeat, "heartbeat")
	a.startLoop(loopCtx, a.deps.ConfigPull, "config pull")
	a.startLoop(loopCtx, a.deps.MetricsPush, "metrics push")
	if a.deps.Backups != nil {
		a.startLoop(loopCtx, a.deps.Backups, "backup schedule")
	}
	if a.deps.DiskWatch != nil {
		a.startLoop(loopCtx, a.deps.DiskWatch, "disk pressure watch")
	}
	if a.deps.HostRestart != nil {
		a.startLoop(loopCtx, a.deps.HostRestart, "host restart")
	}
	if a.deps.Housekeeping != nil {
		a.startLoop(loopCtx, a.deps.Housekeeping, "housekeeping")
	}
	// Step 9: API listener.
	addr, err := a.listenAddr(ctx)
	if err != nil {
		cancel()
		return err
	}
	ln, err := apiserver.ListenWithRetry(ctx, addr, a.deps.Clock, 60*time.Second)
	if err != nil {
		cancel()
		return fmt.Errorf("app: api listener: %w", err)
	}
	a.mu.Lock()
	a.ln = ln
	a.started = true
	a.mu.Unlock()
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		if err := a.deps.Server.Serve(loopCtx, ln); err != nil {
			a.log.Error("api server", "err", err)
		}
	}()
	// Step 10: sd_notify READY=1 and the reconciler startup pass
	// concurrently. The reconciler pass is what (re)opens published
	// ports, so it runs only after steps 4-5 succeeded.
	if a.deps.Notify != nil {
		if err := a.deps.Notify("READY=1"); err != nil {
			a.log.Warn("sd_notify", "err", err)
		}
	}
	a.startLoop(loopCtx, a.deps.Reconciler, "reconciler")
	// SIGHUP reloads the log level only.
	go a.watchHUP(loopCtx)
	return nil
}

// stepRegistered checks the registration and the clone-safety binding.
func (a *App) stepRegistered(ctx context.Context) error {
	if _, ok, err := a.deps.Reg.Get(ctx); err != nil {
		return fmt.Errorf("app: read registration: %w", err)
	} else if !ok {
		return ErrNotRegistered
	}
	if err := a.deps.Reg.CheckHost(ctx, a.deps.IDSource); err != nil {
		if errors.Is(err, register.ErrIdentityMismatch) {
			return ErrIdentityMismatch
		}
		return fmt.Errorf("app: clone-safety check: %w", err)
	}
	return nil
}

// stepPodman pings podman, retrying with backoff for up to 60 s.
func (a *App) stepPodman(ctx context.Context) error {
	backoff := time.Second
	deadline := a.deps.Clock.After(60 * time.Second)
	for {
		err := a.deps.Podman.Ping(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("app: podman unreachable after 60 s: %w", err)
		case <-a.deps.Clock.After(backoff):
			backoff *= 2
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
			a.log.Warn("podman not ready; retrying", "err", err)
		}
	}
}

// startLoop runs one background component until loopCtx is cancelled.
func (a *App) startLoop(ctx context.Context, c interface{ Run(context.Context) }, name string) {
	if c == nil {
		return
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		c.Run(ctx)
	}()
}

// watchHUP reloads the log level on SIGHUP; nothing else changes.
func (a *App) watchHUP(ctx context.Context) {
	if a.deps.HUP == nil || a.deps.Level == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.deps.HUP:
			a.reloadLogLevel()
		}
	}
}

// reloadLogLevel re-reads the SCA_LOG_LEVEL env var (or the config
// default) into the dynamic level.
func (a *App) reloadLogLevel() {
	raw := a.deps.Cfg.LogLevel
	if v := os.Getenv("SCA_LOG_LEVEL"); v != "" {
		raw = v
	}
	lvl, err := parseLevel(raw)
	if err != nil {
		a.log.Warn("SIGHUP: invalid SCA_LOG_LEVEL", "value", raw)
		return
	}
	a.deps.Level.Set(lvl)
	a.log.Info("log level reloaded", "level", lvl)
}

// listenAddr derives the API listen address: the tunnel IP in
// wireguard mode, Cfg.Agent.Listen (default all addresses) in direct
// mode. The firewall's api_sources restrict who may reach it.
func (a *App) listenAddr(ctx context.Context) (string, error) {
	if a.deps.ListenAddr != "" {
		return a.deps.ListenAddr, nil
	}
	port := strconv.Itoa(a.deps.Cfg.Agent.APIPort)
	if a.deps.DirectMode {
		host := a.deps.Cfg.Agent.Listen
		if host == "" {
			host = "0.0.0.0"
		}
		return net.JoinHostPort(host, port), nil
	}
	rec, ok, err := a.deps.Reg.Get(ctx)
	if err != nil {
		return "", fmt.Errorf("app: read registration for listener: %w", err)
	}
	if !ok || rec.TunnelIP == "" {
		return "", errors.New("app: no tunnel IP for the wireguard-mode listener")
	}
	return net.JoinHostPort(rec.TunnelIP, port), nil
}

// Started reports whether Start reached the listener step (tests).
func (a *App) Started() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.started
}

// SetNotify installs the sd_notify function (the CLI wires it after
// NewProduction, from $NOTIFY_SOCKET).
func (a *App) SetNotify(fn func(state string) error) {
	a.mu.Lock()
	a.deps.Notify = fn
	a.mu.Unlock()
}

// SetHUP installs the SIGHUP channel (the CLI wires it after
// NewProduction).
func (a *App) SetHUP(ch <-chan os.Signal) {
	a.mu.Lock()
	a.deps.HUP = ch
	a.mu.Unlock()
}

// Listener returns the API listener, or nil before Start (tests).
func (a *App) Listener() net.Listener {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ln
}

// Stop shuts the agent down: stop accepting API requests (bounded by
// ctx, 30 s in production), cancel the background loops, shut down the
// engine, close the events bus and the DB (checkpoint WAL). Containers
// keep running — the agent never stops workloads on exit.
func (a *App) Stop(ctx context.Context) error {
	// Stop accepting API requests first.
	if err := a.deps.Server.Shutdown(ctx); err != nil {
		return fmt.Errorf("app: api shutdown: %w", err)
	}
	// Cancel the background loops and wait for them.
	a.mu.Lock()
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	// Engine shutdown (cancels in-flight operations).
	a.deps.Engine.Shutdown(ctx)
	// Events bus.
	if a.deps.Bus != nil {
		a.deps.Bus.Close()
	}
	// DB close (checkpoint WAL).
	if a.deps.Store != nil {
		if err := a.deps.Store.Close(); err != nil {
			return fmt.Errorf("app: close state db: %w", err)
		}
	}
	return nil
}

// parseLevel parses a slog level name ("debug", "info", "warn",
// "error"); the empty string is info.
func parseLevel(s string) (slog.Level, error) {
	switch s {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("unknown log level %q", s)
}
