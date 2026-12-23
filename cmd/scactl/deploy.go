// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// readComposeFile reads a compose file, or "-" for stdin.
func readComposeFile(path string) (string, error) {
	if path == "-" {
		b, err := io.ReadAll(os.Stdin)
		return string(b), err
	}
	b, err := os.ReadFile(path)
	return string(b), err
}

// parseEnv parses K=V pairs into a map.
func parseEnv(pairs []string) map[string]string {
	if len(pairs) == 0 {
		return nil
	}
	m := make(map[string]string, len(pairs))
	for _, p := range pairs {
		if k, v, ok := strings.Cut(p, "="); ok {
			m[k] = v
		}
	}
	return m
}

// parseLabels parses K=V pairs into a map.
func parseLabels(pairs []string) map[string]string {
	return parseEnv(pairs)
}

// deployCmd implements `scactl deploy -f compose.yaml --id demo
// [--env K=V ...] [--secret NAME=@file ...] [--wait]`: POST /v1/deployments.
func deployCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	file := fs.String("f", "", "compose file path (or - for stdin)")
	id := fs.String("id", "", "deployment id")
	var envs, labels, hostnames, secrets multiFlag
	fs.Var(&envs, "env", "environment variable K=V (repeatable)")
	fs.Var(&labels, "label", "label K=V (repeatable)")
	fs.Var(&hostnames, "hostname", "hostname (repeatable)")
	fs.Var(&secrets, "secret", "secret environment variable NAME=@file (repeatable)")
	memory := fs.String("memory", "", "memory limit, e.g. 512m")
	cpus := fs.String("cpus", "", "cpu limit, e.g. 0.5")
	wait := fs.Bool("wait", false, "wait for the operation to finish")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if *file == "" || *id == "" {
		fmt.Fprintln(stderr, "deploy: -f and --id are required")
		return 2
	}
	compose, err := readComposeFile(*file)
	if err != nil {
		fmt.Fprintf(stderr, "deploy: read compose: %v\n", err)
		return 1
	}
	spec := apitypes.DeploymentRequest{
		DeploymentID: *id,
		Compose:      compose,
		Env:          parseEnv(envs),
		Labels:       parseLabels(labels),
		Hostnames:    hostnames,
	}
	if len(secrets) > 0 {
		sealed, err := sealSecrets(&g, *id, secrets)
		if err != nil {
			fmt.Fprintf(stderr, "deploy: %v\n", err)
			return 1
		}
		spec.EnvSecret = &apitypes.EnvSecret{Sealed: sealed}
	}
	if *memory != "" || *cpus != "" {
		spec.Resources = &apitypes.Resources{}
		if *memory != "" {
			mb, err := parseMemory(*memory)
			if err != nil {
				fmt.Fprintf(stderr, "deploy: --memory: %v\n", err)
				return 2
			}
			spec.Resources.MemoryBytes = &mb
		}
		if *cpus != "" {
			mc, err := parseCPUs(*cpus)
			if err != nil {
				fmt.Fprintf(stderr, "deploy: --cpus: %v\n", err)
				return 2
			}
			spec.Resources.CPUMillicores = &mc
		}
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "deploy: %v\n", err)
		return 1
	}
	var opts []client.CallOption
	if *wait {
		opts = append(opts, client.WithWait())
	}
	op, err := c.CreateDeployment(context.Background(), spec, opts...)
	if err != nil {
		return apiError(stderr, "deploy", err)
	}
	return writeOperation(stdout, stderr, op)
}

// validateCmd implements `scactl validate -f compose.yaml`:
// POST /v1/compose/validate.
func validateCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	file := fs.String("f", "", "compose file path (or - for stdin)")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if *file == "" {
		fmt.Fprintln(stderr, "validate: -f is required")
		return 2
	}
	compose, err := readComposeFile(*file)
	if err != nil {
		fmt.Fprintf(stderr, "validate: read compose: %v\n", err)
		return 1
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "validate: %v\n", err)
		return 1
	}
	res, err := c.ValidateCompose(context.Background(), apitypes.ComposeValidateRequest{Compose: compose})
	if err != nil {
		return apiError(stderr, "validate", err)
	}
	return writeJSONOut(stdout, stderr, res)
}

// dryRunCmd implements `scactl dry-run -f compose.yaml`:
// POST /v1/deployments?dry_run=true.
func dryRunCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dry-run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	file := fs.String("f", "", "compose file path (or - for stdin)")
	id := fs.String("id", "", "deployment id")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if *file == "" {
		fmt.Fprintln(stderr, "dry-run: -f is required")
		return 2
	}
	compose, err := readComposeFile(*file)
	if err != nil {
		fmt.Fprintf(stderr, "dry-run: read compose: %v\n", err)
		return 1
	}
	spec := apitypes.DeploymentRequest{Compose: compose, DeploymentID: *id}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "dry-run: %v\n", err)
		return 1
	}
	res, err := c.DryRunDeployment(context.Background(), spec)
	if err != nil {
		return apiError(stderr, "dry-run", err)
	}
	return writeJSONOut(stdout, stderr, res)
}

// lsCmd implements `scactl ls [--state S --label K=V --hostname H]`:
// GET /v1/deployments.
func lsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	state := fs.String("state", "", "filter by state")
	var labels multiFlag
	fs.Var(&labels, "label", "filter by label K=V (repeatable)")
	hostname := fs.String("hostname", "", "filter by hostname")
	output := fs.String("o", "json", "output mode: json|table")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "ls: %v\n", err)
		return 1
	}
	page, err := c.ListDeployments(context.Background(), client.ListOptions{
		State:    *state,
		Labels:   parseLabels(labels),
		Hostname: *hostname,
	})
	if err != nil {
		return apiError(stderr, "ls", err)
	}
	mode, err := parseOutputMode(*output)
	if err != nil {
		fmt.Fprintf(stderr, "ls: %v\n", err)
		return 2
	}
	if mode == outputTable {
		rows := [][]string{{"ID", "STATE", "REV", "SERVICES", "HOSTNAMES"}}
		for _, d := range page.Items {
			svcs := make([]string, 0, len(d.Services))
			for s, st := range d.Services {
				svcs = append(svcs, s+"="+st)
			}
			rows = append(rows, []string{d.DeploymentID, d.State, strconv.Itoa(d.Revision), strings.Join(svcs, ","), strings.Join(d.Hostnames, ",")})
		}
		if err := printTable(stdout, rows); err != nil {
			fmt.Fprintf(stderr, "ls: %v\n", err)
			return 1
		}
		return 0
	}
	return writeJSONOut(stdout, stderr, page)
}

// getCmd implements `scactl get ID`: GET /v1/deployments/{id}.
func getCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "get: ID is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "get: %v\n", err)
		return 1
	}
	d, err := c.GetDeployment(context.Background(), fs.Arg(0))
	if err != nil {
		return apiError(stderr, "get", err)
	}
	return writeJSONOut(stdout, stderr, d)
}

// logsCmd implements `scactl logs ID [-f] [--service S]`:
// GET /v1/deployments/{id}/logs.
func logsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	follow := fs.Bool("f", false, "follow the log stream")
	service := fs.String("service", "", "service name")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "logs: ID is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "logs: %v\n", err)
		return 1
	}
	lines, err := c.Logs(context.Background(), fs.Arg(0), client.LogOptions{Service: *service, Follow: *follow})
	if err != nil {
		return apiError(stderr, "logs", err)
	}
	for line := range lines {
		fmt.Fprintf(stdout, "%s\n", line.Line)
	}
	return 0
}

// lifecycleCmd returns a command for stop/start/restart.
func lifecycleCmd(verb string) func(args []string, stdout, stderr io.Writer) int {
	return func(args []string, stdout, stderr io.Writer) int {
		fs := flag.NewFlagSet(verb, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var g globalFlags
		addGlobalFlags(fs, &g)
		service := fs.String("service", "", "service name")
		if err := parseArgs(fs, args); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintf(stderr, "%s: ID is required\n", verb)
			return 2
		}
		c, err := newClient(&g)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", verb, err)
			return 1
		}
		ctx := context.Background()
		var op *apitypes.Operation
		switch verb {
		case "stop":
			op, err = c.StopDeployment(ctx, fs.Arg(0), nil, client.WithService(*service))
		case "start":
			op, err = c.StartDeployment(ctx, fs.Arg(0), client.WithService(*service))
		case "restart":
			op, err = c.RestartDeployment(ctx, fs.Arg(0), client.WithService(*service))
		}
		if err != nil {
			return apiError(stderr, verb, err)
		}
		return writeOperation(stdout, stderr, op)
	}
}

// redeployCmd implements `scactl redeploy ID`: POST /v1/deployments/{id}/redeploy.
func redeployCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redeploy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "redeploy: ID is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "redeploy: %v\n", err)
		return 1
	}
	op, err := c.RedeployDeployment(context.Background(), fs.Arg(0), true)
	if err != nil {
		return apiError(stderr, "redeploy", err)
	}
	return writeOperation(stdout, stderr, op)
}

// deleteCmd implements `scactl delete ID [--keep-volumes] [--wait]`:
// DELETE /v1/deployments/{id}?purge_volumes=false with --keep-volumes.
func deleteCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	keepVolumes := fs.Bool("keep-volumes", false, "keep volumes (purge_volumes=false)")
	wait := fs.Bool("wait", false, "wait for the operation to finish")
	if err := parseArgs(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "delete: ID is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "delete: %v\n", err)
		return 1
	}
	ctx := context.Background()
	op, err := c.DeleteDeployment(ctx, fs.Arg(0), client.WithPurgeVolumes(!*keepVolumes))
	if err != nil {
		return apiError(stderr, "delete", err)
	}
	if *wait {
		var werr error
		op, werr = c.WaitOperation(ctx, op.ID, 500*time.Millisecond)
		if werr != nil {
			return apiError(stderr, "delete", werr)
		}
	}
	return writeOperation(stdout, stderr, op)
}

// execCmd implements `scactl exec ID --service S -- CMD...`:
// POST /v1/deployments/{id}/exec.
func execCmd(args []string, stdout, stderr io.Writer) int {
	// The ID is the first positional; flags follow it; the command comes
	// after "--".
	id, rest := splitFirstPositional(args)
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	service := fs.String("service", "", "service name")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	cmd := fs.Args()
	if id == "" || *service == "" || len(cmd) == 0 {
		fmt.Fprintln(stderr, "exec: ID, --service S and a command are required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "exec: %v\n", err)
		return 1
	}
	op, err := c.Exec(context.Background(), id, apitypes.ExecRequest{Service: *service, Cmd: cmd})
	if err != nil {
		return apiError(stderr, "exec", err)
	}
	return writeOperation(stdout, stderr, op)
}

// splitFirstPositional splits args at the first non-flag argument,
// returning it and the rest. It handles "--" (everything after is
// positional).
func splitFirstPositional(args []string) (string, []string) {
	for i, a := range args {
		if a == "--" {
			return "", args[i+1:]
		}
		if len(a) < 2 || a[0] != '-' {
			return a, append(append([]string{}, args[:i]...), args[i+1:]...)
		}
	}
	return "", args
}

// writeJSONOut writes v as JSON to stdout, returning exit 0 or 1.
func writeJSONOut(stdout, stderr io.Writer, v any) int {
	if err := writeJSON(stdout, v); err != nil {
		fmt.Fprintf(stderr, "write: %v\n", err)
		return 1
	}
	return 0
}

// multiFlag collects repeated string flags.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// parseMemory parses a memory string like "512m" or "1g" into bytes.
func parseMemory(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "g"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "m"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "k"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "k")
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid memory %q", s)
	}
	return int64(n * float64(mult)), nil
}

// parseCPUs parses a cpu string like "0.5" into millicores.
func parseCPUs(s string) (int64, error) {
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, fmt.Errorf("invalid cpus %q", s)
	}
	return int64(n * 1000), nil
}
