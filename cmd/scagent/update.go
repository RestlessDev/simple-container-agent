// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/RestlessDev/simple-container-agent/internal/app"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/selfupdate"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// binDir holds the agent's binaries (a variable for tests).
var binDir = "/usr/local/bin"

// updateCmd implements `scagent update` (task 46). Two modes:
//
//	--check    what the auto-update timer runs: report the current
//	           version and the auto-update policy (off by default).
//	--rollback the watchdog entry point (scagent-update.service,
//	           OnFailure=): mark any in-flight agent.upgrade operation
//	           failed with details.rolled_back, restore the previous
//	           binary (scagent.prev) and restart the agent.
func updateCmd(args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/scagent/config.yaml", "config file path")
	rollback := fs.Bool("rollback", false, "restore the previous binary and restart (watchdog)")
	check := fs.Bool("check", false, "report the current version and auto-update policy")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 {
		fmt.Fprintln(os.Stderr, "usage: scagent update [--check|--rollback] [--config PATH]")
		return 2
	}
	if *rollback && *check {
		fmt.Fprintln(os.Stderr, "usage: scagent update [--check|--rollback] [--config PATH]")
		return 2
	}
	if *rollback {
		return updateRollback(*configPath)
	}
	return updateCheck(*configPath)
}

func updateCheck(configPath string) int {
	cfg, err := config.Load(configPath, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "update: config:", err)
		return 1
	}
	fmt.Printf("scagent %s\n", version.String())
	fmt.Printf("auto-update: disabled by default (optional future work; the watchdog handles rollbacks)\n")
	_ = cfg
	return 0
}

// updateRollback marks in-flight agent.upgrade operations failed with
// details.rolled_back, restores the previous binary and restarts the
// agent so the restored binary takes over (task 46 watchdog). It
// tolerates a missing scagent.prev (the rollback already happened).
//
// It acts only on an upgrade whose new binary is installed but not yet
// confirmed by a healthy start; otherwise it leaves the binary and the
// service alone. That keeps OnFailure=scagent-update.service silent
// for non-upgrade failures (e.g. "not registered" or a first-boot DB
// race), so systemd does not enter a restart storm rate-limited to the
// point where a later legitimate `systemctl restart` is refused.
func updateRollback(configPath string) int {
	cfg, err := config.Load(configPath, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "update rollback: config:", err)
		return 1
	}
	// OnFailure= fires for every failure of the agent, and scagent.prev
	// outlives a good upgrade: without this check, any later crash would
	// silently downgrade the agent.
	if !app.UpgradeAwaitingVerdict(cfg.Agent.DataDir) {
		fmt.Println("update rollback: no unconfirmed upgrade; nothing to do")
		return 0
	}
	ctx := context.Background()
	st, err := state.Open(ctx, filepath.Join(cfg.Agent.DataDir, "state.db"), sys.RealClock{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "update rollback: open state:", err)
		return 1
	}
	defer st.Close()
	restart := false
	opsSvc := &ops.Service{Store: st, Clock: sys.RealClock{}}
	if unfinished, err := opsSvc.ListUnfinished(ctx); err == nil {
		for _, op := range unfinished {
			if op.Kind != apitypes.OpAgentUpgrade {
				continue
			}
			_ = opsSvc.FailWithResult(ctx, op.ID,
				fmt.Errorf("self-update failed after the binary swap; rolled back"),
				map[string]any{"rolled_back": true})
			restart = true
		}
	}
	if err := selfupdate.Rollback(binDir); err != nil {
		fmt.Fprintln(os.Stderr, "update rollback:", err)
	} else {
		// A previous binary was restored; bounce the service onto it.
		restart = true
	}
	if restart {
		if err := exec.CommandContext(ctx, "systemctl", "restart", "scagent").Run(); err != nil {
			fmt.Fprintln(os.Stderr, "update rollback: restart:", err)
		}
	}
	return 0
}
