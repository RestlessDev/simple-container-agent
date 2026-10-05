// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Applier builds the firewall Model, validates it with nft -c and
// applies it atomically with nft -f. Apply is serialized by a mutex and
// short-circuits when the rendered ruleset is unchanged since the last
// successful apply (the in-memory hash is empty after a reboot, so the
// first Apply after agent start always re-applies — fail closed).
type Applier struct {
	Run    sys.Runner
	Store  *state.Store
	Podman podman.Client
	Cfg    config.Config
	Groups GroupSource

	mu       sync.Mutex
	lastHash [sha256.Size]byte
	applied  bool
}

// Apply builds, renders, checks (nft -c -f -) and applies (nft -f -)
// the ruleset, then persists it to <config_dir>/firewall.nft for the
// boot-time systemd unit (installer, task 42). The ruleset is passed on
// stdin, never via a temp path with user data in its name.
func (a *Applier) Apply(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	m, err := a.BuildModel(ctx)
	if err != nil {
		return err
	}
	rules, err := Render(m)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(rules)
	if a.applied && a.lastHash == hash {
		return nil // no change: skip nft entirely
	}
	// Always check first: a bad model must never touch the live table.
	if err := a.runNft(ctx, []string{"-c", "-f", "-"}, rules); err != nil {
		return err
	}
	if err := a.runNft(ctx, []string{"-f", "-"}, rules); err != nil {
		return err
	}
	if err := a.persistRules(rules); err != nil {
		return err
	}
	a.lastHash = hash
	a.applied = true
	return nil
}

// Current returns the live ruleset for diagnostics (nft list table).
func (a *Applier) Current(ctx context.Context) (string, error) {
	res, err := a.Run.Run(ctx, sys.Cmd{Name: "nft", Args: []string{"list", "table", "inet", "scagent"}})
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return "", apierr.NewCode(apierr.Internal, "nft_missing")
		}
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("nft list: exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return string(res.Stdout), nil
}

// Remove deletes the inet scagent table (decommission, guide §10.8).
// A missing table is not an error.
func (a *Applier) Remove(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	res, err := a.Run.Run(ctx, sys.Cmd{Name: "nft", Args: []string{"delete", "table", "inet", "scagent"}})
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return apierr.NewCode(apierr.Internal, "nft_missing")
		}
		return err
	}
	if res.ExitCode != 0 && !bytes.Contains(res.Stderr, []byte("No such file or directory")) {
		return fmt.Errorf("nft delete table: exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	a.applied = false
	a.lastHash = [sha256.Size]byte{}
	return nil
}

// runNft runs nft with the ruleset on stdin and fails on a non-zero
// exit, including nft's stderr in the error.
func (a *Applier) runNft(ctx context.Context, args []string, rules []byte) error {
	res, err := a.Run.Run(ctx, sys.Cmd{Name: "nft", Args: args, Stdin: bytes.NewReader(rules)})
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return apierr.NewCode(apierr.Internal, "nft_missing")
		}
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("nft %s: exit %d: %s", strings.Join(args, " "), res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// persistRules writes the ruleset to <config_dir>/firewall.nft
// atomically: temp file in the same directory, fsync, rename, 0600.
func (a *Applier) persistRules(rules []byte) error {
	dir := a.Cfg.Agent.ConfigDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".firewall.nft.*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(rules); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, "firewall.nft"))
}
