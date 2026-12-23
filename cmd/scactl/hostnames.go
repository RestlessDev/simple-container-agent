// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// hostnamesCmd implements `scactl hostnames ls|get|set`.
func hostnamesCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "hostnames: subcommand ls|get|set required")
		return 2
	}
	switch args[0] {
	case "ls":
		return hostnamesLs(args[1:], stdout, stderr)
	case "get":
		return hostnamesGet(args[1:], stdout, stderr)
	case "set":
		return hostnamesSet(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "hostnames: unknown subcommand %q\n", args[0])
		return 2
	}
}

// hostnamesLs implements `scactl hostnames ls`: GET /v1/hostnames.
func hostnamesLs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hostnames ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "hostnames ls: %v\n", err)
		return 1
	}
	rows, err := c.ListHostnames(context.Background())
	if err != nil {
		return apiError(stderr, "hostnames ls", err)
	}
	return writeJSONOut(stdout, stderr, rows)
}

// hostnamesGet implements `scactl hostnames get NAME`: GET /v1/hostnames/{name}.
func hostnamesGet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hostnames get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "hostnames get: NAME is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "hostnames get: %v\n", err)
		return 1
	}
	row, err := c.GetHostname(context.Background(), fs.Arg(0))
	if err != nil {
		return apiError(stderr, "hostnames get", err)
	}
	return writeJSONOut(stdout, stderr, row)
}

// hostnamesSet implements `scactl hostnames set ID NAME...`:
// PUT /v1/deployments/{id}/hostnames.
func hostnamesSet(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hostnames set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "hostnames set: ID is required")
		return 2
	}
	id := fs.Arg(0)
	names := fs.Args()[1:]
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "hostnames set: %v\n", err)
		return 1
	}
	if err := c.PutHostnames(context.Background(), id, apitypes.HostnamesRequest{Hostnames: names}); err != nil {
		return apiError(stderr, "hostnames set", err)
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}
