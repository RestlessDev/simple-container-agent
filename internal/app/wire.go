// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	mathrand "math/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/agentapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/backupapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/deployments"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/eventsapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/fleetapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/logsapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/metricsapi"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/cpclient"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/firewall"
	"github.com/RestlessDev/simple-container-agent/internal/fleet"
	"github.com/RestlessDev/simple-container-agent/internal/hostrestart"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/metrics/container"
	"github.com/RestlessDev/simple-container-agent/internal/metrics/host"
	"github.com/RestlessDev/simple-container-agent/internal/metrics/push"
	"github.com/RestlessDev/simple-container-agent/internal/oomlog"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	podmanhttp "github.com/RestlessDev/simple-container-agent/internal/podman/http"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/quota"
	"github.com/RestlessDev/simple-container-agent/internal/reconcile"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
	"github.com/RestlessDev/simple-container-agent/internal/webhooks"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// NewProduction builds the fully wired agent from the config (task 38).
// Every component is constructed here; the App itself only depends on
// the narrow interfaces of app.go.
func NewProduction(cfg config.Config, log *slog.Logger) (*App, error) {
	clk := sys.RealClock{}
	rnd := rand.Reader
	ctx := context.Background()

	// State DB (migrations) and identity.
	st, err := state.Open(ctx, filepath.Join(cfg.Agent.DataDir, "state.db"), clk)
	if err != nil {
		return nil, fmt.Errorf("app: open state db: %w", err)
	}
	ident, _, err := identity.LoadOrCreate(filepath.Join(cfg.Agent.DataDir, "keys"), rnd, clk)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("app: load identity: %w", err)
	}
	reg := register.NewIdentityStore(st)

	// Podman.
	pod := podmanhttp.New(podmanhttp.Config{Socket: cfg.Podman.Socket})

	// At-rest box and sealer.
	boxKey, err := atrest.LoadOrCreateKey(atRestKeyPath(cfg, log), rnd)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("app: at-rest key: %w", err)
	}
	box := atrest.NewBox(boxKey)

	// Ops, ports, capacity.
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: rnd}
	alloc := ports.New(st, ports.DefaultRange(), cfg.Policy().ReservedPorts,
		ports.RealProbe{}, mathrand.New(mathrand.NewSource(0)))
	hi := newHostInfo(cfg)
	ledger := capacity.New(st, hi.Host(), capacityCfg(cfg), hi)

	// Quota.
	quotaMgr := quota.NewXFS(&sys.ExecRunner{}, st, cfg.Quota.MountPoint, cfg.Quota.ProjectIDBase)
	hi.quotaOK = func() bool { ok, _ := quotaMgr.Supported(context.Background()); return ok }

	// Events bus.
	bus := events.NewBus(st, clk)

	// Sign keyset and TLS pin set from the registration.
	keys := sign.NewKeySet()
	pins := fleet.NewPinSet(nil)
	loadCPKeys(ctx, reg, keys, pins)

	// WireGuard manager: empty config until the first fleet bundle
	// reconfigures it (task 37).
	wgMgr := wireguard.NewManager(&sys.ExecRunner{}, clk, net.DefaultResolver,
		wireguard.Config{Interface: cfg.Wireguard.Interface}, log)

	// Firewall applier; Groups is wired after the fleet manager exists
	// (the fleet manager implements firewall.GroupSource).
	fw := &firewall.Applier{Run: &sys.ExecRunner{}, Store: st, Podman: pod, Cfg: cfg}

	// Fleet config manager with the runtime callbacks.
	hbInterval := register.DefaultHeartbeatInterval
	var metricsURL *string
	fleetMgr := fleet.NewManager(&fleet.Manager{
		Store:    fleet.NewStore(st),
		Keys:     keys,
		Pins:     pins,
		WG:       wgMgr,
		Firewall: fw,
		Events:   bus,
		Clock:    clk,
		Log:      log,
		Local: fleet.LocalConfig{
			AllowBroadCIDRs: cfg.Firewall.AllowBroadCIDRs,
			AllowDirect:     cfg.Wireguard.AllowDirect,
			FeatureFlags:    localFeatures(cfg),
			WGInterface:     cfg.Wireguard.Interface,
			WGListenPort:    cfg.Wireguard.ListenPort,
		},
		Resolver:            net.DefaultResolver,
		Identity:            reg,
		WGKey:               func() [32]byte { return ident.WGPriv },
		OnHeartbeatInterval: func(d time.Duration) { hbInterval = d },
		OnWebhookURL: func(u string) {
			if u == "" {
				return
			}
			if err := st.SetWebhookConfig(ctx, state.WebhookConfig{URL: u, Events: []string{"*"}}); err != nil {
				log.Warn("fleet config: store webhook url", "err", err)
			}
		},
		OnMetricsURL: func(u *string) { metricsURL = u },
		// guide §16.1: backup targets may be delivered in fleet config.
		OnBackupTargets: func(ts map[string]apitypes.BackupTarget) {
			store := openBackupTargets(st, ident.EncPriv)
			for name, tg := range ts {
				t, sealed := backupapi.TargetFromWire(name, tg)
				if err := store.Put(ctx, name, t, sealed); err != nil {
					log.Warn("fleet config: store backup target", "target", name, "err", err)
				}
			}
		},
	})
	fw.Groups = fleetMgr

	// Gated features (exec, allow_setuid, nested_containers,
	// image_builds): local setting AND fleet flag (AND host preflight for
	// the last two).
	preflight := func() (bool, string) { return nestedPreflight(cfg, "") }
	builder := func() (bool, string) { return builderPreflight("") }
	features := featureSource{builder: builder, cfg: cfg, fleet: fleetMgr, quotaOK: hi.quotaOK, nested: preflight}

	// Engine.
	eng := engine.New(engine.Deps{
		Store: st, Podman: pod, Ops: opsSvc, Ports: alloc, Cap: ledger,
		Sealer: identitySealer{encPriv: ident.EncPriv}, AtRest: box,
		Clock: clk, Rand: rnd, Cfg: cfg, Quota: quotaMgr, Firewall: fw,
		// The restore pipeline reseals backed-up secrets to this agent.
		EncPub:                 ident.EncPub,
		Features:               featureGate{cfg: cfg, fleet: fleetMgr, preflight: preflight, builder: builder},
		BuilderAppArmorProfile: builderAppArmorProfile(""),
		Log:                    log,
	})

	// Reconciler.
	machine := hostrestart.Linux{Run: &sys.ExecRunner{}}
	var oomKilled func(string) bool
	if kernelLog, err := oomlog.Open("/dev/kmsg"); err == nil {
		oomKilled = kernelLog.Killed
	} else {
		log.Warn("kernel log unavailable: service.oom depends on podman noticing the kill", "err", err)
	}
	rec := reconcile.New(reconcile.Deps{
		Store: st, Podman: pod, Engine: eng, Quota: quotaMgr,
		Firewall: fw, Clock: clk, Cfg: cfg, Log: log,
		BootTime: machine.BootTime(), HostStopping: machine.Stopping,
		OOMKilled: oomKilled,
	})

	// Upgrader (task 46). Test/mirror affordances come from the
	// environment (never on by default): SCA_UPDATE_INSECURE allows
	// plain-HTTP release mirrors, SCA_UPDATE_ALLOWED_HOSTS overrides the
	// download host allowlist, and SCA_UPDATE_EXTRA_KEYS adds
	// comma-separated base64 release public keys. Production installs set
	// none of these.
	upAllowedHosts, upInsecure, upExtraKeys := updateEnvKnobs()
	upgrader := &Upgrader{
		Ops: opsSvc, Reconciler: rec, Run: &sys.ExecRunner{},
		BinDir: "/usr/local/bin", StagingDir: "/var/tmp/scagent",
		JournalPath: UpgradeJournalPath(cfg.Agent.DataDir),
		Log:         log, Clk: clk,
		// The spec flow ends with systemctl restart scagent; the new
		// process completes the journaled operation (task 46).
		RestartAfterSwap:      true,
		AllowedHosts:          upAllowedHosts,
		AllowInsecureEndpoint: upInsecure,
		ExtraKeys:             upExtraKeys,
	}

	// Metrics collectors (tasks 32, 33).
	hostStore := host.NewStore(st)
	hostCol := host.NewCollector(realFS{}, clk, hostStore, host.Options{
		Interval: time.Duration(cfg.Metrics.SampleInterval),
		DataDir:  cfg.Agent.DataDir,
		Log:      log,
	})
	contStore := container.NewStore(st)
	contHub := container.NewHub(64)
	contCol := container.NewCollector(container.CollectorDeps{
		Podman:      pod,
		Quota:       quotaMgr,
		DiskLimit:   diskLimitSource{st: st},
		Deployments: deploymentSource{st: st},
		Store:       contStore,
		Clock:       clk,
		Log:         log,
	})

	// Webhook sender (task 35).
	httpClient := cpclient.NewHTTPClient("")
	if cfg.CP.Insecure {
		// Development-only: skip CP TLS verification (matches the
		// `--allow-insecure-cp` register flag).
		httpClient = cpclient.NewInsecureClient()
	}
	client := httpClient
	agentID := ""
	if rec, ok, err := reg.Get(ctx); err == nil && ok {
		agentID = rec.AgentID
	}
	restarts := &hostrestart.Manager{
		Host: machine, Store: st, Events: bus, Clock: clk, Log: log,
		AgentID: agentID, Allowed: cfg.Features.HostRestarts, Policy: fleetMgr.HostRestarts,
		Unfinished: func(ctx context.Context) (int, error) {
			l, err := opsSvc.ListUnfinished(ctx)
			return len(l), err
		},
		Pause: rec.SetPaused,
	}
	sender := webhooks.NewSender(st, bus, clk, rnd, log, agentID,
		ident.SignPriv, client)

	// Registration signer, heartbeat and config puller (task 36).
	signer := &register.Signer{Priv: ident.SignPriv, ID: agentID, Clk: clk, Rnd: rnd}
	puller := &register.ConfigPuller{
		HTTP:      client,
		Signer:    signer,
		Store:     reg,
		Applier:   fleetMgr,
		Clock:     clk,
		Log:       log,
		Interval:  func() time.Duration { return hbInterval },
		ETagStore: register.NewKVETagStore(st),
	}
	var heart *register.Heartbeater
	health := healthSource{st: st, pod: pod, wg: wgMgr, fleet: fleetMgr, ledger: ledger, clk: clk,
		skew: func() time.Duration { return heart.ClockSkew() }}
	heart = &register.Heartbeater{
		HTTP:     client,
		Signer:   signer,
		Store:    reg,
		Clock:    clk,
		Log:      log,
		State:    heartbeatState(st, ledger, wgMgr, fleetMgr, health, restarts, clk),
		Interval: func() time.Duration { return hbInterval },
		OnNewGen: func(ctx context.Context) { _ = puller.PullNow(ctx) },
	}

	// Metrics pusher (task 33).
	pusher := &push.Pusher{
		HTTP:        client,
		Signer:      signer,
		Clock:       clk,
		Log:         log,
		Host:        hostLatest(hostCol),
		Deployments: contCol.All,
		MetricsURL:  func() *string { return metricsURL },
	}

	// API server and routes.
	level := new(slog.LevelVar)
	level.Set(parseLevelOr(cfg.LogLevel))
	audit, err := apiserver.NewFileAuditSink(filepath.Join(cfg.Agent.DataDir, "audit.log"), 10<<20, 3, clk)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("app: audit sink: %w", err)
	}
	srv := apiserver.New(apiserver.Options{
		GetCert: func() tls.Certificate { c, _ := ident.Current(); return c },
		Keys:    keys,
		Logger:  log,
		Clock:   clk,
		Version: version.Short(),
		Rnd:     rnd,
		Nonces:  sign.NewNonceCache(clk, sign.DefaultWindow, 4096),
		Idem:    st,
		Audit:   audit,
		Ops:     opsSvc,
	})
	backupSchedule := registerRoutes(srv, registerDeps{
		st: st, ident: ident, reg: reg, pod: pod, eng: eng, rec: rec,
		ledger: ledger, wg: wgMgr, bus: bus, sender: sender, fleet: fleetMgr,
		hostStore: hostStore, contStore: contStore, contHub: contHub,
		hostCol: hostCol, contCol: contCol, pusher: pusher, hi: hi, health: health, features: features,
		cfg: cfg, clk: clk, log: log, ops: opsSvc, keys: keys, fw: fw,
		upgrader: upgrader, restarts: restarts,
	})

	// The app's fleet adapter applies the persisted last-good bundle.
	fleetAdapter := fleetAdapter{m: fleetMgr}

	return New(Deps{
		Cfg:         cfg,
		Log:         log,
		Clock:       clk,
		Rnd:         rnd,
		Store:       st,
		Identity:    ident,
		Reg:         reg,
		IDSource:    identity.RealIDSource{},
		Podman:      pod,
		Fleet:       fleetAdapter,
		Firewall:    fw,
		WG:          wgMgr,
		Quota:       quotaMgr,
		Engine:      eng,
		Reconciler:  rec,
		HostMetrics: hostCol,
		ContMetrics: contCol,
		Bus:         bus,
		Webhooks:    sender,
		Heartbeat:   heart,
		ConfigPull:  puller,
		MetricsPush: pusher,
		Backups:     backupSchedule,
		DiskWatch: &diskWatcher{ledger: ledger, probe: hi, pruner: pod, st: st, clk: clk, log: log,
			stopLargest: cfg.Disk.PressurePolicy == "stop_largest", stopper: eng,
			sizer: deploymentSizer(quotaMgr, eng), quotas: quotaReporter(quotaMgr)},
		HostRestart:  restarts,
		Housekeeping: &housekeeper{events: events.NewStore(st, clk), ops: opsSvc, idempotency: st, clk: clk, log: log},
		Server:       srv,
		Level:        level,
		DirectMode:   cfg.Wireguard.AllowDirect,
		Runner:       &sys.ExecRunner{},
		Disk:         hi,
		// The restarted process completes a journaled agent.upgrade
		// operation once its healthy-start steps have run (task 46).
		RecoverUpgrade: func(ctx context.Context) error {
			return recoverUpgrade(ctx, opsSvc, bus, upgrader.journalPath(),
				version.Version, log)
		},
		FailInterruptedOps: func(ctx context.Context) error {
			closed, err := opsSvc.FailInterrupted(ctx)
			for _, op := range closed {
				log.Warn("operation interrupted by an agent restart; marked failed",
					"op", op.ID, "kind", op.Kind, "deployment", op.DeploymentID)
			}
			return err
		},
	}), nil
}

// updateEnvKnobs reads the SCA_UPDATE_* test/mirror affordances. All
// default to safe values; production installs never set them.
func updateEnvKnobs() (allowedHosts []string, insecure bool, extraKeys [][]byte) {
	for _, h := range strings.Split(os.Getenv("SCA_UPDATE_ALLOWED_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			allowedHosts = append(allowedHosts, h)
		}
	}
	insecure = os.Getenv("SCA_UPDATE_INSECURE") == "1"
	for _, k := range strings.Split(os.Getenv("SCA_UPDATE_EXTRA_KEYS"), ",") {
		kb, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
		if err == nil && len(kb) == ed25519.PublicKeySize {
			extraKeys = append(extraKeys, kb)
		}
	}
	return allowedHosts, insecure, extraKeys
}

// registerDeps carries everything the route registration needs.
type registerDeps struct {
	st        *state.Store
	ident     *identity.Identity
	reg       *register.IdentityStore
	pod       podman.Client
	eng       *engine.Engine
	rec       *reconcile.Reconciler
	ledger    *capacity.Ledger
	wg        *wireguard.Manager
	bus       *events.Bus
	sender    *webhooks.Sender
	fleet     *fleet.Manager
	hostStore *host.Store
	contStore *container.Store
	contHub   *container.Hub
	hostCol   *host.Collector
	contCol   *container.Collector
	pusher    *push.Pusher
	hi        *hostInfo
	health    healthSource
	features  featureSource
	cfg       config.Config
	clk       sys.Clock
	log       *slog.Logger
	ops       *ops.Service
	keys      *sign.KeySet
	fw        *firewall.Applier
	upgrader  *Upgrader
	restarts  *hostrestart.Manager
}

// registerRoutes wires every API package onto the server.
func registerRoutes(s *apiserver.Server, d registerDeps) *backup.Schedule {
	bw := registerBackup(s, d, backupConfig{
		allowInsecure:  d.cfg.Backup.AllowInsecureEndpoint || os.Getenv("SCA_BACKUP_ALLOW_INSECURE") == "1",
		bandwidthLimit: int64(d.cfg.Backup.BandwidthLimit),
	})
	agentapi.Register(s, agentapi.Deps{
		State:        d.st,
		Identity:     identityInfo{ident: d.ident, reg: d.reg, hi: d.hi, fleet: d.fleet},
		Capacity:     capacitySource{ledger: d.ledger},
		WG:           wgStatus{wg: d.wg, direct: d.cfg.Wireguard.AllowDirect},
		Health:       d.health,
		Logs:         agentLogs{path: filepath.Join(d.cfg.Agent.DataDir, "agent.log")},
		Rotator:      keyRotator{ident: d.ident, clk: d.clk},
		Decommission: &Decommissioner{Store: d.st, Engine: d.eng, Podman: d.pod, Firewall: d.fw, WG: d.wg, Identity: d.ident, Reg: d.reg, Ops: d.ops, DataDir: d.cfg.Agent.DataDir, RuntimeDir: d.cfg.Agent.RuntimeDir, Log: d.log},
		Upgrader:     d.upgrader,
		HostRestart:  d.restarts,
		Features:     d.features,
		Clock:        d.clk,
		Version:      version.Short(),
		Log:          d.log,
	})
	deployments.Register(s, deployments.Deps{
		Engine: d.eng, Lifecycle: d.eng,
		State: deploymentState{st: d.st, pod: d.pod, clk: d.clk},
		Ops:   d.ops,
		// Restore is wired by registerBackup (task 45): the backupapi
		// handlers drive the full restore pipeline on the engine.
		Restore:   bw.restore,
		Hostnames: hostnameIndex{st: d.st},
		Features:  d.features,
		Clock:     d.clk,
		Log:       d.log,
	})
	logsapi.Register(s, logsapi.Deps{Podman: d.pod, State: d.st, Clock: d.clk, Log: d.log})
	eventsapi.Register(s, eventsapi.Deps{Bus: d.bus, State: d.st, Clock: d.clk, Log: d.log})
	metricsapi.Register(s, metricsapi.Deps{
		Latest:              d.hostCol.Latest,
		Range:               d.hostStore.Range,
		Clock:               d.clk,
		Log:                 d.log,
		DeploymentLatest:    d.contCol.All,
		DeploymentLatestOne: d.contCol.Latest,
		DeploymentRange:     d.contStore.Range,
		DeploymentExists:    deploymentExists{d.st}.Exists,
		Subscribe:           d.contHub.Subscribe,
		Unsubscribe:         d.contHub.Unsubscribe,
	})
	fleetapi.Register(s, fleetapi.Deps{
		Apply:            d.fleet.Apply,
		ApplyNetworkOnly: d.fleet.ApplyNetworkOnly,
		Log:              d.log,
	})
	return bw.schedule
}

// deploymentExists reports whether a deployment exists (404 check).
type deploymentExists struct{ st *state.Store }

func (e deploymentExists) Exists(ctx context.Context, depID string) (bool, error) {
	_, err := e.st.GetDeployment(ctx, depID)
	if err == nil {
		return true, nil
	}
	if err == state.ErrNotFound {
		return false, nil
	}
	return false, err
}

// fleetAdapter adapts *fleet.Manager to the app's FleetConfig
// interface: apply the persisted last-good bundle at startup.
type fleetAdapter struct{ m *fleet.Manager }

// ApplyStored applies the stored bundle, or no-ops when none is
// stored (empty groups, default deny).
func (a fleetAdapter) ApplyStored(ctx context.Context) error {
	raw, ok, err := a.m.Store.Bundle(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	_, _, err = a.m.Apply(ctx, raw, "startup")
	return err
}

// Apply applies a fleet-config bundle (register.ConfigApplier): the
// registration response's fleet_config is applied before any port
// opens (task 36 step 6b).
func (a fleetAdapter) Apply(ctx context.Context, raw []byte, source string) (int64, bool, error) {
	return a.m.Apply(ctx, raw, source)
}

// LoadCPKeys reloads the CP key set and TLS pins from the identity
// store (guide §18.3 rotation). The register flow calls it after the
// identity is persisted and before the fleet config is applied.
func (a fleetAdapter) LoadCPKeys(ctx context.Context) error {
	loadCPKeys(ctx, a.m.Identity, a.m.Keys, a.m.Pins)
	return nil
}

// loadCPKeys loads the registration's CP keys and TLS pins into the
// keyset and pin set (guide §18.3 rotation).
func loadCPKeys(ctx context.Context, reg fleet.IdentitySource, keys *sign.KeySet, pins *fleet.PinSet) {
	rec, ok, err := reg.Get(ctx)
	if err != nil || !ok {
		return
	}
	var pinned []sign.PinnedKey
	for _, k := range rec.CPKeys {
		pub, err := base64.StdEncoding.DecodeString(k.Ed25519)
		if err != nil {
			continue
		}
		role, err := sign.ParseRole(k.Role)
		if err != nil {
			continue
		}
		pinned = append(pinned, sign.PinnedKey{ID: k.ID, Pub: pub, Role: role})
	}
	if len(pinned) > 0 {
		keys.Replace(pinned)
	}
	if len(rec.TLSClientSPKI) > 0 {
		pins.Replace(rec.TLSClientSPKI)
	}
}

// identitySealer opens sealed values with the agent's encryption key.
type identitySealer struct{ encPriv []byte }

func (s identitySealer) Open(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	return seal.Open(s.encPriv, sv, aad)
}

// identityInfo implements agentapi.IdentityInfo.
type identityInfo struct {
	ident *identity.Identity
	reg   *register.IdentityStore
	hi    *hostInfo
	fleet *fleet.Manager
}

func (i identityInfo) AgentID() string {
	rec, ok, err := i.reg.Get(context.Background())
	if err != nil || !ok {
		return ""
	}
	return rec.AgentID
}

func (i identityInfo) PublicKeys() apitypes.PublicKeys {
	_, pin := i.ident.Current()
	return apitypes.PublicKeys{
		Sign:    base64.StdEncoding.EncodeToString(i.ident.SignPub),
		Enc:     base64.StdEncoding.EncodeToString(i.ident.EncPub),
		WG:      base64.StdEncoding.EncodeToString(i.ident.WGPub[:]),
		TLSSPKI: pin,
	}
}

func (i identityInfo) Labels() map[string]string { return nil }

func (i identityInfo) Tunnel() apitypes.TunnelInfo {
	rec, ok, err := i.reg.Get(context.Background())
	if err != nil || !ok {
		return apitypes.TunnelInfo{Mode: "direct"}
	}
	return apitypes.TunnelInfo{Mode: rec.TunnelMode, IP: rec.TunnelIP}
}

func (i identityInfo) Host() apitypes.HostFacts {
	f, err := i.hi.Facts(context.Background())
	if err != nil {
		return apitypes.HostFacts{}
	}
	return f
}

func (i identityInfo) AppliedGeneration() int64 {
	gen, err := i.fleet.Store.Generation(context.Background())
	if err != nil {
		return 0
	}
	return gen
}

func (i identityInfo) StartedAt() time.Time {
	return processStart
}

// capacitySource implements agentapi.CapacitySource.
type capacitySource struct{ ledger *capacity.Ledger }

func (c capacitySource) Snapshot(ctx context.Context) (capacity.Snapshot, error) {
	return c.ledger.Snapshot(ctx)
}

// wgStatus implements agentapi.WGStatus; direct mode reports not_found.
type wgStatus struct {
	wg     *wireguard.Manager
	direct bool
}

func (w wgStatus) Status(ctx context.Context) (wireguard.Status, error) {
	if w.direct {
		return wireguard.Status{}, fmt.Errorf("wireguard: not available in direct mode")
	}
	return w.wg.Status(ctx)
}

// healthSource implements agentapi.HealthSource (guide §10.2).
type healthSource struct {
	st     *state.Store
	pod    podman.Client
	wg     *wireguard.Manager
	fleet  *fleet.Manager
	ledger *capacity.Ledger
	clk    sys.Clock
	skew   func() time.Duration // agent-minus-CP offset from heartbeats
}

// maxHealthySkew is half the signed-request window (guide §7.2: 60 s):
// beyond it, requests from a CP whose clock drifts further will fail.
const maxHealthySkew = 30 * time.Second

func (h healthSource) Health(ctx context.Context) apitypes.Health {
	checks := map[string]apitypes.HealthCheck{}
	var reasons []string
	status := "ok"

	if err := h.pod.Ping(ctx); err != nil {
		checks["podman"] = apitypes.HealthCheck{OK: false}
		reasons = append(reasons, "podman unreachable")
		status = "failing"
	} else {
		checks["podman"] = apitypes.HealthCheck{OK: true}
	}

	if st, err := h.wg.Status(ctx); err == nil {
		hs := lastHandshake(st)
		ok := !hs.IsZero() && h.clk.Now().Sub(hs) < 3*time.Minute
		checks["wireguard"] = apitypes.HealthCheck{OK: ok, LastHandshake: &hs}
		if !ok {
			reasons = append(reasons, "tunnel handshake stale")
			status = "degraded"
		}
	}

	if gen, err := h.fleet.Store.Generation(ctx); err == nil {
		checks["fleet_config"] = apitypes.HealthCheck{OK: true, AppliedGeneration: &gen}
	}

	if p, err := h.ledger.DiskPressure(ctx); err == nil && p != capacity.PressureNone {
		checks["disk"] = apitypes.HealthCheck{OK: false}
		reasons = append(reasons, "disk pressure")
		status = "degraded"
	} else if err == nil {
		checks["disk"] = apitypes.HealthCheck{OK: true}
	}

	if min := h.fleet.MinAgentVersion(ctx); min != "" && version.Below(min) {
		reasons = append(reasons, fmt.Sprintf("agent version %s is below the fleet minimum %s; upgrade it", version.Version, min))
		if status == "ok" {
			status = "degraded"
		}
	}

	if h.skew != nil {
		if sk := h.skew(); sk > maxHealthySkew || sk < -maxHealthySkew {
			reasons = append(reasons, fmt.Sprintf("clock skew against the control plane: %s", sk.Round(time.Second)))
			if status == "ok" {
				status = "degraded"
			}
		}
	}

	return apitypes.Health{Status: status, Checks: checks, DegradedReasons: reasons}
}

// agentLogs implements agentapi.AgentLogs: the agent's own log file.
type agentLogs struct{ path string }

func (a agentLogs) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	ch := make(chan podman.LogLine, 16)
	f, err := os.Open(a.path)
	if err != nil {
		close(ch)
		return ch, err
	}
	go func() {
		defer f.Close()
		defer close(ch)
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			select {
			case <-ctx.Done():
				return
			case ch <- podman.LogLine{Stream: "stdout", Text: sc.Text()}:
			}
		}
	}()
	return ch, nil
}

// keyRotator implements agentapi.KeyRotator.
type keyRotator struct {
	ident *identity.Identity
	clk   sys.Clock
}

func (k keyRotator) Rotate(ctx context.Context) (apitypes.RotateKeyResponse, func(), error) {
	resp, err := k.ident.Rotate(ctx, rand.Reader, k.clk)
	if err != nil {
		return apitypes.RotateKeyResponse{}, nil, err
	}
	return resp, func() { _ = k.ident.NextTLSConfig() }, nil
}

// featureSource implements agentapi.FeatureSource.
type featureSource struct {
	cfg     config.Config
	fleet   fleetFlags            // nil: no fleet config consulted
	quotaOK func() bool           // nil: quotas supported
	nested  func() (bool, string) // nested preflight; nil: passes
	builder func() (bool, string) // image-builds host checks
}

// Exec is the local features.exec, unless the fleet config turns it
// off explicitly (feature_flags.exec: false).
func (f featureSource) Exec() bool {
	if !f.cfg.Features.Exec {
		return false
	}
	if f.fleet != nil {
		if v, ok := f.fleet.FeatureFlags(context.Background())["exec"]; ok && !v {
			return false
		}
	}
	return true
}

func (f featureSource) Features() []string {
	if f.Exec() {
		return []string{"exec"}
	}
	return nil
}

func (f featureSource) Capabilities() map[string]bool {
	q, n := true, true
	if f.quotaOK != nil {
		q = f.quotaOK()
	}
	if f.nested != nil {
		n, _ = f.nested()
	}
	b := true
	if f.builder != nil {
		b, _ = f.builder()
	}
	return capabilities(f.cfg, q, n, b)
}

// deploymentSource lists deployment ids for the container metrics
// collector (task 33).
type deploymentSource struct{ st *state.Store }

func (s deploymentSource) ListDeploymentIDs(ctx context.Context) ([]string, error) {
	deps, err := s.st.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(deps))
	for _, d := range deps {
		ids = append(ids, d.ID)
	}
	return ids, nil
}

// diskLimitSource reads a deployment's disk_quota_bytes (0 = none).
type diskLimitSource struct{ st *state.Store }

func (s diskLimitSource) DiskLimit(ctx context.Context, depID string) (int64, error) {
	dep, err := s.st.GetDeployment(ctx, depID)
	if err != nil {
		return 0, err
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return 0, err
	}
	if spec.Resources != nil && spec.Resources.DiskQuotaBytes != nil {
		return *spec.Resources.DiskQuotaBytes, nil
	}
	return 0, nil
}

// heartbeatState builds the Heartbeater.State function (task 36).
func heartbeatState(st *state.Store, ledger *capacity.Ledger, wg *wireguard.Manager, fleet *fleet.Manager,
	health healthSource, restarts *hostrestart.Manager, clk sys.Clock) func() register.HeartbeatState {
	return func() register.HeartbeatState {
		ctx := context.Background()
		gen, _ := fleet.Store.Generation(ctx)
		deps, _ := st.ListDeployments(ctx, state.DeploymentFilter{})
		running, degraded := 0, 0
		for _, d := range deps {
			if d.State != apitypes.StateRunning {
				continue
			}
			running++
			svcs, _ := st.ListServices(ctx, d.ID)
			if slices.ContainsFunc(svcs, func(s state.Service) bool { return s.Down }) {
				degraded++
			}
		}
		h := health.Health(ctx)
		hs := register.HeartbeatState{
			Version:           version.Short(),
			UptimeS:           int64(clk.Now().Sub(processStart).Seconds()),
			AppliedGeneration: gen,
			Deployments:       apitypes.HeartbeatDeployments{Total: len(deps), Running: running, Degraded: degraded},
			Health:            h.Status,
			DegradedReasons:   h.DegradedReasons,
		}
		if hs.DegradedReasons == nil {
			hs.DegradedReasons = []string{}
		}
		if snap, err := ledger.Snapshot(ctx); err == nil {
			hs.Capacity = apitypes.HeartbeatCapacity{
				MemoryFreeBytes:   snap.Free.MemoryBytes,
				CPUFreeMillicores: snap.Free.CPUMillicores,
				DiskFreeBytes:     snap.Free.DiskBytes,
				PortsFree:         snap.Free.Ports,
			}
		}
		if st, err := wg.Status(ctx); err == nil {
			if hsTime := lastHandshake(st); !hsTime.IsZero() {
				hsCopy := hsTime
				hs.LastHandshake = &hsCopy
			}
		}
		if r, err := restarts.Status(ctx); err == nil && r.State != apitypes.HostRestartNotNeeded {
			hs.HostRestart = &r
		}
		return hs
	}
}

// processStart is when this agent process started (uptime_s).
var processStart = time.Now()

// lastHandshake returns the most recent handshake across the peers.
func lastHandshake(st wireguard.Status) time.Time {
	var latest time.Time
	for _, p := range st.Peers {
		if p.LastHandshake.After(latest) {
			latest = p.LastHandshake
		}
	}
	return latest
}

// capacityCfg builds the capacity ledger config from the agent config.
func capacityCfg(c config.Config) capacity.Config {
	return capacity.Config{
		ReserveMemoryBytes:   int64(c.Limits.ReserveMemory),
		ReserveDiskPercent:   int64(c.Disk.LowFreePercent),
		ReserveCPUMillicores: int64(c.Limits.ReserveCPUMillicores),
		OvercommitCPU:        c.Limits.Overcommit.CPU,
		OvercommitMemory:     c.Limits.Overcommit.Memory,
		OvercommitDisk:       c.Limits.Overcommit.Disk,
		MaxDeployments:       c.Limits.MaxDeployments,
		DefaultMemoryBytes:   int64(c.Defaults.ServiceMemory),
		DiskLowPercent:       float64(c.Disk.LowFreePercent),
		DiskCriticalPercent:  float64(c.Disk.CriticalFreePercent),
	}
}

// parseLevelOr parses a level name, defaulting to info.
func parseLevelOr(s string) slog.Level {
	lvl, err := parseLevel(s)
	if err != nil {
		return slog.LevelInfo
	}
	return lvl
}

// versionString returns the build version line.
func versionString() string {
	return version.String()
}

// hostInfo reads the host facts (guide §5.3, §10.1) from /proc and
// statfs. It implements register.FactsSource, the capacity Host and
// DiskProbe sources, and the agentapi IdentityInfo.Host.
type hostInfo struct {
	cfg     config.Config
	fs      realFS
	quotaOK func() bool // nil: supported
}

// nestedOK runs the nested-containers preflight.
func (h *hostInfo) nestedOK() bool {
	ok, _ := nestedPreflight(h.cfg, "")
	return ok
}

// builderOK runs the image-builds preflight.
func (h *hostInfo) builderOK() bool {
	ok, _ := builderPreflight("")
	return ok
}

func newHostInfo(cfg config.Config) *hostInfo {
	return &hostInfo{cfg: cfg, fs: realFS{}}
}

// Facts reads the host facts.
func (h *hostInfo) Facts(ctx context.Context) (apitypes.HostFacts, error) {
	hostname, _ := os.Hostname()
	mem := readMemTotalBytes(h.fs)
	disk := h.diskBytes()
	return apitypes.HostFacts{
		Hostname:     hostname,
		CPUCount:     runtime.NumCPU(),
		MemoryBytes:  mem,
		DiskBytes:    disk,
		OS:           runtime.GOOS,
		Kernel:       kernelVersion(),
		Arch:         runtime.GOARCH,
		Capabilities: capabilities(h.cfg, h.quotaOK == nil || h.quotaOK(), h.nestedOK(), h.builderOK()),
	}, nil
}

// Host returns the capacity host block.
func (h *hostInfo) Host() capacity.Host {
	f, _ := h.Facts(context.Background())
	return capacity.Host{
		MemoryBytes: f.MemoryBytes,
		DiskBytes:   f.DiskBytes,
		CPUs:        f.CPUCount,
		PortsTotal:  ports.DefaultRange().Hi - ports.DefaultRange().Lo + 1,
	}
}

// FreePercent implements capacity.DiskProbe via statfs.
func (h *hostInfo) FreePercent(ctx context.Context) (float64, error) {
	st, err := h.fs.Statfs(h.cfg.Agent.DataDir)
	if err != nil {
		return 0, err
	}
	if st.Blocks == 0 {
		return 0, nil
	}
	return float64(st.Bfree) / float64(st.Blocks) * 100, nil
}

func (h *hostInfo) diskBytes() int64 {
	st, err := h.fs.Statfs(h.cfg.Agent.DataDir)
	if err != nil {
		return 0
	}
	return int64(st.Blocks) * int64(st.Bsize)
}

// readMemTotalBytes reads MemTotal from /proc/meminfo.
func readMemTotalBytes(fs realFS) int64 {
	b, err := fs.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				var kb int64
				if _, err := fmt.Sscanf(fields[1], "%d", &kb); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

// kernelVersion reads the kernel release from /proc/sys/kernel/osrelease.
func kernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// realFS reads /proc and calls statfs(2): the host metrics collector's
// file surface (the host package's realFS is unexported).
type realFS struct{}

// ReadFile reads a file (e.g. /proc/stat).
func (realFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

// Statfs calls statfs(2) on path.
func (realFS) Statfs(path string) (host.Statfs, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return host.Statfs{}, err
	}
	return host.Statfs{
		Blocks: st.Blocks,
		Bfree:  st.Bfree,
		Bsize:  st.Bsize,
		Files:  st.Files,
		Ffree:  st.Ffree,
	}, nil
}

// hostLatest adapts the host collector's Latest to the pusher's
// (sample, ok) shape.
func hostLatest(c *host.Collector) func() (apitypes.HostSample, bool) {
	return func() (apitypes.HostSample, bool) {
		s := c.Latest()
		return s, !s.Time.IsZero()
	}
}

// atRestKeyPath picks where the at-rest data key lives. By default it is
// persisted under the data dir so redeploy, recreate and scheduled
// backups work after a reboot. With features.persist_secrets: false it
// lives in the runtime dir (tmpfs, kept across agent restarts by
// RuntimeDirectoryPreserve, gone after a reboot), and a persisted key
// from an earlier setting is removed.
func atRestKeyPath(cfg config.Config, log *slog.Logger) string {
	persisted := filepath.Join(cfg.Agent.DataDir, "atrest.key")
	if cfg.Features.PersistSecrets || cfg.Agent.RuntimeDir == "" {
		return persisted
	}
	if err := os.Remove(persisted); err == nil {
		log.Warn("persist_secrets is false: removed the persisted at-rest key; stored secrets must be re-sent")
	}
	return filepath.Join(cfg.Agent.RuntimeDir, "atrest.key")
}
