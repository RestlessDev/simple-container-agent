// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// agentCmd returns a command that fetches one agent read endpoint and
// prints the result as JSON.
func agentCmd(name string) func(args []string, stdout, stderr io.Writer) int {
	return func(args []string, stdout, stderr io.Writer) int {
		fs := flag.NewFlagSet(name, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var g globalFlags
		addGlobalFlags(fs, &g)
		if err := parseArgs(fs, args); err != nil {
			return 2
		}
		c, err := newClient(&g)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			return 1
		}
		ctx := context.Background()
		var v any
		switch name {
		case "info":
			v, err = c.AgentInfo(ctx)
		case "health":
			v, err = c.AgentHealth(ctx)
		case "capacity":
			v, err = c.Capacity(ctx)
		case "wireguard":
			v, err = c.WireGuard(ctx)
		}
		if err != nil {
			return apiError(stderr, name, err)
		}
		if err := writeJSON(stdout, v); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			return 1
		}
		return 0
	}
}

// rotateKeyCmd implements `scactl rotate-key`: POST /v1/agent/rotate-key
// and print the new pins.
func rotateKeyCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rotate-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "rotate-key: %v\n", err)
		return 1
	}
	resp, err := c.RotateKey(context.Background())
	if err != nil {
		return apiError(stderr, "rotate-key", err)
	}
	fmt.Fprintf(stdout, "tls_spki: %s\n", resp.TLSSPKI)
	fmt.Fprintf(stdout, "sign: %s\n", resp.PublicKeys.Sign)
	fmt.Fprintf(stdout, "enc: %s\n", resp.PublicKeys.Enc)
	fmt.Fprintf(stdout, "effective_at: %s\n", resp.EffectiveAt.Format("2006-01-02T15:04:05Z07:00"))
	return 0
}

// upgradeCmd implements `scactl upgrade --version V --url URL --sha256 H
// --signature S`: POST /v1/agent/upgrade.
func upgradeCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	version := fs.String("version", "", "target version")
	url := fs.String("url", "", "download URL")
	sha256 := fs.String("sha256", "", "sha256 of the artifact")
	signature := fs.String("signature", "", "signature of the artifact")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if *version == "" || *url == "" || *sha256 == "" || *signature == "" {
		fmt.Fprintln(stderr, "upgrade: --version, --url, --sha256 and --signature are required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "upgrade: %v\n", err)
		return 1
	}
	op, err := c.Upgrade(context.Background(), apitypes.UpgradeRequest{
		Version:   *version,
		URL:       *url,
		SHA256:    *sha256,
		Signature: *signature,
	})
	if err != nil {
		return apiError(stderr, "upgrade", err)
	}
	return writeOperation(stdout, stderr, op)
}

// hostRestartCmd implements `scactl host-restart [--at RFC3339]`: show the
// host's pending restart, or move it.
func hostRestartCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("host-restart", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	at := fs.String("at", "", "move the planned restart to this time (RFC 3339)")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	var when time.Time
	if *at != "" {
		var err error
		if when, err = time.Parse(time.RFC3339, *at); err != nil {
			fmt.Fprintf(stderr, "host-restart: --at: %v\n", err)
			return 2
		}
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "host-restart: %v\n", err)
		return 1
	}
	var st *apitypes.HostRestart
	if when.IsZero() {
		st, err = c.HostRestart(context.Background())
	} else {
		st, err = c.ScheduleHostRestart(context.Background(), when)
	}
	if err != nil {
		return apiError(stderr, "host-restart", err)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(st); err != nil {
		fmt.Fprintf(stderr, "host-restart: %v\n", err)
		return 1
	}
	return 0
}

// decommissionCmd implements `scactl decommission --confirm AGENT_ID`:
// POST /v1/agent/decommission. The confirm flag is required.
func decommissionCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decommission", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	confirm := fs.String("confirm", "", "the agent id to confirm decommission")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if *confirm == "" {
		fmt.Fprintln(stderr, "decommission: --confirm AGENT_ID is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "decommission: %v\n", err)
		return 1
	}
	op, err := c.Decommission(context.Background(), *confirm)
	if err != nil {
		return apiError(stderr, "decommission", err)
	}
	return writeOperation(stdout, stderr, op)
}
