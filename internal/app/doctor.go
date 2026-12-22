// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Check is one doctor result (guide §4.2).
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// Doctor runs the diagnostic checks without starting the agent. Every
// check is non-destructive: nothing is applied, created or deleted.
func (a *App) Doctor(ctx context.Context) []Check {
	var out []Check
	out = append(out, a.checkPodman(ctx))
	out = append(out, a.checkState(ctx))
	out = append(out, a.checkIdentity())
	out = append(out, a.checkRegistered(ctx))
	out = append(out, a.checkNft(ctx))
	out = append(out, a.checkWireGuard(ctx))
	out = append(out, a.checkQuota(ctx))
	out = append(out, a.checkDisk(ctx))
	out = append(out, checkNested(a.deps.Cfg, ""))
	out = append(out, checkBuilder(a.deps.Cfg, ""))
	return out
}

func (a *App) checkPodman(ctx context.Context) Check {
	if err := a.deps.Podman.Ping(ctx); err != nil {
		return Check{Name: "podman", OK: false, Detail: err.Error()}
	}
	return Check{Name: "podman", OK: true, Detail: "reachable"}
}

func (a *App) checkState(ctx context.Context) Check {
	if a.deps.Store == nil {
		return Check{Name: "state", OK: false, Detail: "no state store"}
	}
	if _, err := a.deps.Store.ListDeployments(ctx, state.DeploymentFilter{}); err != nil {
		return Check{Name: "state", OK: false, Detail: err.Error()}
	}
	return Check{Name: "state", OK: true, Detail: "db open"}
}

func (a *App) checkIdentity() Check {
	if a.deps.Identity == nil {
		return Check{Name: "identity", OK: false, Detail: "no identity"}
	}
	keysDir := filepath.Join(a.deps.Cfg.Agent.DataDir, "keys")
	if _, err := os.Stat(keysDir); err != nil {
		return Check{Name: "identity", OK: false, Detail: err.Error()}
	}
	return Check{Name: "identity", OK: true, Detail: "keys present"}
}

func (a *App) checkRegistered(ctx context.Context) Check {
	_, ok, err := a.deps.Reg.Get(ctx)
	if err != nil {
		return Check{Name: "registered", OK: false, Detail: err.Error()}
	}
	if !ok {
		// A fresh install is not registered yet; that is expected
		// state, not a failure (smoke level 1: doctor has no FAIL).
		return Check{Name: "registered", OK: true, Detail: "not registered (expected on a fresh install)"}
	}
	return Check{Name: "registered", OK: true, Detail: "registered"}
}

func (a *App) checkNft(ctx context.Context) Check {
	res, err := a.deps.Runner.Run(ctx, sys.Cmd{Name: "nft", Args: []string{"--version"}})
	if err != nil || res.ExitCode != 0 {
		return Check{Name: "nft", OK: false, Detail: "nft binary missing or failing"}
	}
	return Check{Name: "nft", OK: true, Detail: strings.TrimSpace(string(res.Stdout))}
}

func (a *App) checkWireGuard(ctx context.Context) Check {
	if a.deps.DirectMode {
		return Check{Name: "wireguard", OK: true, Detail: "direct mode (skipped)"}
	}
	_, ok, err := a.deps.Reg.Get(ctx)
	if err != nil {
		return Check{Name: "wireguard", OK: false, Detail: err.Error()}
	}
	if !ok {
		// Not registered: no tunnel is expected yet (smoke level 1).
		return Check{Name: "wireguard", OK: true, Detail: "not registered (skipped)"}
	}
	if _, err := a.deps.WG.Status(ctx); err != nil {
		return Check{Name: "wireguard", OK: false, Detail: err.Error()}
	}
	return Check{Name: "wireguard", OK: true, Detail: "up"}
}

func (a *App) checkQuota(ctx context.Context) Check {
	ok, why := a.deps.Quota.Supported(ctx)
	if !ok {
		return Check{Name: "quota", OK: false, Detail: why}
	}
	return Check{Name: "quota", OK: true, Detail: "supported"}
}

func (a *App) checkDisk(ctx context.Context) Check {
	if a.deps.Disk == nil {
		return Check{Name: "disk", OK: true, Detail: "n/a"}
	}
	pct, err := a.deps.Disk.FreePercent(ctx)
	if err != nil {
		return Check{Name: "disk", OK: false, Detail: err.Error()}
	}
	return Check{Name: "disk", OK: true, Detail: fmt.Sprintf("%.1f%% free", pct)}
}

// checkBuilder reports whether the host can run builder-profile services
// (features.image_builds).
func checkBuilder(cfg config.Config, root string) Check {
	if !cfg.Features.ImageBuilds {
		return Check{Name: "image_builds", OK: true, Detail: "disabled (features.image_builds)"}
	}
	if ok, why := builderPreflight(root); !ok {
		return Check{Name: "image_builds", OK: false, Detail: why}
	}
	return Check{Name: "image_builds", OK: true, Detail: "preflight passed"}
}

// checkNested reports whether the host can run nested-profile services
// (features.nested_containers). It checks devices, user namespaces and
// the seccomp profile; the e2e suite runs a real nested podman.
func checkNested(cfg config.Config, root string) Check {
	if !cfg.Features.NestedContainers {
		return Check{Name: "nested_containers", OK: true, Detail: "disabled (features.nested_containers)"}
	}
	if ok, why := nestedPreflight(cfg, root); !ok {
		return Check{Name: "nested_containers", OK: false, Detail: why}
	}
	detail := "preflight passed"
	if note := nestedAppArmorNote(cfg, root); note != "" {
		detail += "; " + note
	}
	return Check{Name: "nested_containers", OK: true, Detail: detail}
}
