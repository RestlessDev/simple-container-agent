// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// adminKeyCmd implements `scagent admin-key add --config PATH --id ID
// --ed25519 PUBB64 [--role admin]`: register an extra control-plane key
// on a stopped agent (guide §7.3, direct-admin mode). It is a doctor
// sibling: it runs against the agent's data dir, not the running daemon.
func adminKeyCmd(args []string) int {
	// Go's flag package stops parsing at the first non-flag argument, and
	// the usage spells `admin-key add --id ...`. Accept the `add` token at
	// either the front (documented) or the back (flag-parseable) by pulling
	// it out of the flag list first.
	parsed := args
	haveAdd := false
	for i, a := range args {
		if a == "add" {
			haveAdd = true
			parsed = append(append([]string{}, args[:i]...), args[i+1:]...)
			break
		}
	}
	fs := flag.NewFlagSet("admin-key", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/scagent/config.yaml", "config file path")
	id := fs.String("id", "", "key id")
	ed25519B64 := fs.String("ed25519", "", "Ed25519 public key, base64")
	role := fs.String("role", "admin", "key role: admin|read-only")
	if err := fs.Parse(parsed); err != nil {
		return 2
	}
	if len(fs.Args()) != 0 || !haveAdd {
		fmt.Fprintln(os.Stderr, "usage: scagent admin-key add --id ID --ed25519 PUBB64 [--role admin]")
		return 2
	}
	if *id == "" || *ed25519B64 == "" {
		fmt.Fprintln(os.Stderr, "admin-key add: --id and --ed25519 are required")
		return 2
	}
	pub, err := base64.StdEncoding.DecodeString(*ed25519B64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		fmt.Fprintln(os.Stderr, "admin-key add: --ed25519 must be a base64 Ed25519 public key")
		return 2
	}
	if *role != "admin" && *role != "read-only" {
		fmt.Fprintln(os.Stderr, "admin-key add: --role must be admin or read-only")
		return 2
	}

	cfg, err := config.Load(*configPath, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 2
	}
	ctx := context.Background()
	st, err := state.Open(ctx, filepath.Join(cfg.Agent.DataDir, "state.db"), sys.RealClock{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "admin-key add: open state:", err)
		return 1
	}
	defer st.Close()
	reg := register.NewIdentityStore(st)

	rec, ok, err := reg.Get(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "admin-key add:", err)
		return 1
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "admin-key add: agent is not registered; register it first")
		return 1
	}

	// Replace or append the key with the given id.
	replaced := false
	for i := range rec.CPKeys {
		if rec.CPKeys[i].ID == *id {
			rec.CPKeys[i].Ed25519 = *ed25519B64
			rec.CPKeys[i].Role = *role
			replaced = true
			break
		}
	}
	if !replaced {
		rec.CPKeys = append(rec.CPKeys, state.CPKey{ID: *id, Ed25519: *ed25519B64, Role: *role})
	}
	if err := reg.Set(ctx, rec); err != nil {
		fmt.Fprintln(os.Stderr, "admin-key add:", err)
		return 1
	}
	fmt.Printf("admin-key add: %s (%s) %s\n", *id, *role, "added")
	return 0
}
