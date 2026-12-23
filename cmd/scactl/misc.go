// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// metricsCmd implements `scactl metrics [ID]`: GET /v1/metrics (host) or
// GET /v1/deployments/{id}/metrics.
func metricsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "metrics: %v\n", err)
		return 1
	}
	ctx := context.Background()
	if fs.NArg() == 1 {
		s, err := c.DeploymentMetrics(ctx, fs.Arg(0))
		if err != nil {
			return apiError(stderr, "metrics", err)
		}
		return writeJSONOut(stdout, stderr, s)
	}
	s, err := c.HostMetrics(ctx)
	if err != nil {
		return apiError(stderr, "metrics", err)
	}
	return writeJSONOut(stdout, stderr, s)
}

// eventsCmd implements `scactl events [-f]`: GET /v1/events.
func eventsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	follow := fs.Bool("f", false, "follow the event stream")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "events: %v\n", err)
		return 1
	}
	ch, err := c.Events(context.Background(), 0, *follow)
	if err != nil {
		return apiError(stderr, "events", err)
	}
	for ev := range ch {
		if err := writeJSON(stdout, ev); err != nil {
			fmt.Fprintf(stderr, "events: %v\n", err)
			return 1
		}
	}
	return 0
}

// networkCmd implements `scactl network put -f groups.json`:
// PUT /v1/agent/network.
func networkCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "put" {
		fmt.Fprintln(stderr, "network: subcommand put required")
		return 2
	}
	fs := flag.NewFlagSet("network put", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	file := fs.String("f", "", "signed bundle JSON file (or - for stdin)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *file == "" {
		fmt.Fprintln(stderr, "network put: -f is required")
		return 2
	}
	bundle, err := readBundle(*file)
	if err != nil {
		fmt.Fprintf(stderr, "network put: %v\n", err)
		return 1
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "network put: %v\n", err)
		return 1
	}
	res, err := c.PutNetwork(context.Background(), bundle)
	if err != nil {
		return apiError(stderr, "network put", err)
	}
	return writeJSONOut(stdout, stderr, res)
}

// configCmd implements `scactl config put -f bundle.json`:
// PUT /v1/agent/config.
func configCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "put" {
		fmt.Fprintln(stderr, "config: subcommand put required")
		return 2
	}
	fs := flag.NewFlagSet("config put", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	file := fs.String("f", "", "signed bundle JSON file (or - for stdin)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *file == "" {
		fmt.Fprintln(stderr, "config put: -f is required")
		return 2
	}
	bundle, err := readBundle(*file)
	if err != nil {
		fmt.Fprintf(stderr, "config put: %v\n", err)
		return 1
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "config put: %v\n", err)
		return 1
	}
	res, err := c.PutConfig(context.Background(), bundle)
	if err != nil {
		return apiError(stderr, "config put", err)
	}
	return writeJSONOut(stdout, stderr, res)
}

// webhooksCmd implements `scactl webhooks set --url URL [--events E,...]`:
// PUT /v1/agent/webhooks.
func webhooksCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "set" {
		fmt.Fprintln(stderr, "webhooks: subcommand set required")
		return 2
	}
	fs := flag.NewFlagSet("webhooks set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	url := fs.String("url", "", "webhook URL")
	events := fs.String("events", "", "comma-separated event types (default all)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *url == "" {
		fmt.Fprintln(stderr, "webhooks set: --url is required")
		return 2
	}
	var evs []string
	if *events != "" {
		evs = splitComma(*events)
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "webhooks set: %v\n", err)
		return 1
	}
	if err := c.PutWebhooks(context.Background(), apitypes.WebhooksRequest{URL: *url, Events: evs}); err != nil {
		return apiError(stderr, "webhooks set", err)
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}

// wgCmd implements `scactl wg proxy-config`: prints peer entries for
// extra proxy hosts (guide §4.3).
func wgCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wg", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 || fs.Arg(0) != "proxy-config" {
		fmt.Fprintln(stderr, "wg: subcommand proxy-config required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "wg proxy-config: %v\n", err)
		return 1
	}
	info, err := c.AgentInfo(context.Background())
	if err != nil {
		return apiError(stderr, "wg proxy-config", err)
	}
	status, err := c.WireGuard(context.Background())
	if err != nil {
		return apiError(stderr, "wg proxy-config", err)
	}
	// Print the agent's own peer entry so an extra proxy host can join
	// the overlay (guide §4.3).
	fmt.Fprintf(stdout, "[Peer]\n")
	fmt.Fprintf(stdout, "PublicKey = %s\n", info.PublicKeys.WG)
	fmt.Fprintf(stdout, "AllowedIPs = %s\n", status.TunnelIP)
	if status.ListenPort != 0 {
		fmt.Fprintf(stdout, "Endpoint = <agent-public-ip>:%d\n", status.ListenPort)
	}
	return 0
}

// readBundle reads a signed bundle JSON file (or stdin for "-").
func readBundle(path string) (apitypes.SignedBundle, error) {
	var b apitypes.SignedBundle
	if path == "-" {
		if err := jsonDecode(os.Stdin, &b); err != nil {
			return b, err
		}
		return b, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return b, err
	}
	defer f.Close()
	if err := jsonDecode(f, &b); err != nil {
		return b, err
	}
	return b, nil
}

// splitComma splits a comma-separated list, trimming spaces.
func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
