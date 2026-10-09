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

// backupCmd implements `scactl backup create|ls|discover|rm|verify`.
func backupCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "backup: subcommand create|ls|discover|rm|verify required")
		return 2
	}
	switch args[0] {
	case "create":
		return backupCreate(args[1:], stdout, stderr)
	case "ls":
		return backupLs(args[1:], stdout, stderr)
	case "discover":
		return backupDiscover(args[1:], stdout, stderr)
	case "rm":
		return backupRm(args[1:], stdout, stderr)
	case "verify":
		return backupVerify(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "backup: unknown subcommand %q\n", args[0])
		return 2
	}
}

// backupCreate implements `scactl backup create ID --target T
// [--consistency stop|hooks|live] [--recipient KID=PUBB64 ...] [--note N]`.
func backupCreate(args []string, stdout, stderr io.Writer) int {
	id, rest := splitFirstPositional(args)
	fs := flag.NewFlagSet("backup create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	target := fs.String("target", "", "backup target name")
	consistency := fs.String("consistency", "", "stop|hooks|live")
	var recipients multiFlag
	fs.Var(&recipients, "recipient", "recipient KID=PUBB64 (repeatable)")
	note := fs.String("note", "", "backup note")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if id == "" || *target == "" {
		fmt.Fprintln(stderr, "backup create: ID and --target are required")
		return 2
	}
	req := apitypes.BackupRequest{Target: *target, Consistency: *consistency, Note: *note}
	for _, r := range recipients {
		kid, pub, ok := strings.Cut(r, "=")
		if !ok {
			fmt.Fprintf(stderr, "backup create: --recipient must be KID=PUBB64\n")
			return 2
		}
		req.Recipients = append(req.Recipients, apitypes.Recipient{KID: kid, Pub: pub})
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "backup create: %v\n", err)
		return 1
	}
	op, err := c.CreateBackup(context.Background(), id, req)
	if err != nil {
		return apiError(stderr, "backup create", err)
	}
	return writeOperation(stdout, stderr, op)
}

// backupLs implements `scactl backup ls [ID]`: GET /v1/deployments/{id}/backups.
func backupLs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup ls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "backup ls: %v\n", err)
		return 1
	}
	var list []apitypes.BackupInfo
	if fs.NArg() == 1 {
		list, err = c.ListBackups(context.Background(), fs.Arg(0))
	} else {
		list, err = c.ListBackups(context.Background(), "")
	}
	if err != nil {
		return apiError(stderr, "backup ls", err)
	}
	return writeJSONOut(stdout, stderr, list)
}

// backupDiscover implements `scactl backup discover --target T [--prefix P]`:
// GET /v1/backups?target=&prefix=.
func backupDiscover(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup discover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	target := fs.String("target", "", "backup target name")
	prefix := fs.String("prefix", "", "object key prefix")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *target == "" {
		fmt.Fprintln(stderr, "backup discover: --target is required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "backup discover: %v\n", err)
		return 1
	}
	list, err := c.DiscoverBackups(context.Background(), *target, *prefix)
	if err != nil {
		return apiError(stderr, "backup discover", err)
	}
	return writeJSONOut(stdout, stderr, list)
}

// backupRm implements `scactl backup rm BACKUP_ID --target T --deployment ID`:
// DELETE /v1/backups/{id}?target=&deployment_id=.
func backupRm(args []string, stdout, stderr io.Writer) int {
	backupID, rest := splitFirstPositional(args)
	fs := flag.NewFlagSet("backup rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	target := fs.String("target", "", "backup target name")
	deployment := fs.String("deployment", "", "deployment id")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if backupID == "" || *target == "" || *deployment == "" {
		fmt.Fprintln(stderr, "backup rm: BACKUP_ID, --target and --deployment are required")
		return 2
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "backup rm: %v\n", err)
		return 1
	}
	op, err := c.DeleteBackup(context.Background(), *target, *deployment, backupID)
	if err != nil {
		return apiError(stderr, "backup rm", err)
	}
	return writeOperation(stdout, stderr, op)
}

// backupVerify implements `scactl backup verify ID --backup-id B --target T
// --key-file F`: POST /v1/deployments/{id}/backups/verify.
func backupVerify(args []string, stdout, stderr io.Writer) int {
	id, rest := splitFirstPositional(args)
	fs := flag.NewFlagSet("backup verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	backupID := fs.String("backup-id", "", "backup id")
	target := fs.String("target", "", "backup target name")
	keyFile := fs.String("key-file", "", "path to the sealed key file")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if id == "" || *backupID == "" || *target == "" || *keyFile == "" {
		fmt.Fprintln(stderr, "backup verify: ID, --backup-id, --target and --key-file are required")
		return 2
	}
	sealed, err := readSealedKey(*keyFile)
	if err != nil {
		fmt.Fprintf(stderr, "backup verify: %v\n", err)
		return 1
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "backup verify: %v\n", err)
		return 1
	}
	op, err := c.VerifyBackup(context.Background(), id, apitypes.VerifyBackupRequest{
		Target:    *target,
		BackupID:  *backupID,
		SealedKey: sealed,
	})
	if err != nil {
		return apiError(stderr, "backup verify", err)
	}
	return writeOperation(stdout, stderr, op)
}

// restoreCmd implements `scactl restore --deployment-id NEW --target T
// --backup-id B --source ID --key-file F [--hostname H --env K=V --memory 512m]`:
// POST /v1/deployments with restore_from.
func restoreCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	deploymentID := fs.String("deployment-id", "", "new deployment id")
	target := fs.String("target", "", "backup target name")
	backupID := fs.String("backup-id", "", "backup id")
	source := fs.String("source", "", "source deployment id")
	keyFile := fs.String("key-file", "", "path to the sealed key file")
	var hostnames multiFlag
	fs.Var(&hostnames, "hostname", "hostname override (repeatable)")
	var envs multiFlag
	fs.Var(&envs, "env", "env override K=V (repeatable)")
	memory := fs.String("memory", "", "memory override, e.g. 512m")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *deploymentID == "" || *target == "" || *backupID == "" || *source == "" || *keyFile == "" {
		fmt.Fprintln(stderr, "restore: --deployment-id, --target, --backup-id, --source and --key-file are required")
		return 2
	}
	sealed, err := readSealedKey(*keyFile)
	if err != nil {
		fmt.Fprintf(stderr, "restore: %v\n", err)
		return 1
	}
	spec := apitypes.DeploymentRequest{
		DeploymentID: *deploymentID,
		RestoreFrom: &apitypes.RestoreFrom{
			Target:             *target,
			BackupID:           *backupID,
			SourceDeploymentID: *source,
			SealedKey:          sealed,
		},
	}
	if len(hostnames) > 0 || len(envs) > 0 || *memory != "" {
		ov := &apitypes.RestoreOverrides{}
		if len(hostnames) > 0 {
			ov.Hostnames = hostnames
		}
		if len(envs) > 0 {
			ov.Env = parseEnv(envs)
		}
		if *memory != "" {
			mb, err := parseMemory(*memory)
			if err != nil {
				fmt.Fprintf(stderr, "restore: --memory: %v\n", err)
				return 2
			}
			ov.Resources = &apitypes.Resources{MemoryBytes: &mb}
		}
		spec.Overrides = ov
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "restore: %v\n", err)
		return 1
	}
	op, err := c.CreateDeployment(context.Background(), spec)
	if err != nil {
		return apiError(stderr, "restore", err)
	}
	return writeOperation(stdout, stderr, op)
}

// backupTargetsCmd implements `scactl backup-targets put -f targets.json`:
// PUT /v1/agent/backup-targets.
func backupTargetsCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || args[0] != "put" {
		fmt.Fprintln(stderr, "backup-targets: subcommand put required")
		return 2
	}
	fs := flag.NewFlagSet("backup-targets put", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var g globalFlags
	addGlobalFlags(fs, &g)
	file := fs.String("f", "", "targets JSON file (or - for stdin)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *file == "" {
		fmt.Fprintln(stderr, "backup-targets put: -f is required")
		return 2
	}
	var req apitypes.BackupTargetsRequest
	if *file == "-" {
		if err := jsonDecode(os.Stdin, &req); err != nil {
			fmt.Fprintf(stderr, "backup-targets put: %v\n", err)
			return 1
		}
	} else {
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintf(stderr, "backup-targets put: %v\n", err)
			return 1
		}
		defer f.Close()
		if err := jsonDecode(f, &req); err != nil {
			fmt.Fprintf(stderr, "backup-targets put: %v\n", err)
			return 1
		}
	}
	c, err := newClient(&g)
	if err != nil {
		fmt.Fprintf(stderr, "backup-targets put: %v\n", err)
		return 1
	}
	if err := c.PutBackupTargets(context.Background(), req); err != nil {
		return apiError(stderr, "backup-targets put", err)
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}

// readSealedKey reads a sealed key JSON file.
func readSealedKey(path string) (apitypes.SealedValue, error) {
	var sv apitypes.SealedValue
	f, err := os.Open(path)
	if err != nil {
		return sv, err
	}
	defer f.Close()
	if err := jsonDecode(f, &sv); err != nil {
		return sv, err
	}
	return sv, nil
}
