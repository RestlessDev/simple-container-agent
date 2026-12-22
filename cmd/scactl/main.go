// SPDX-License-Identifier: Apache-2.0

// Command scactl is the operator CLI for a single agent (task 41). It
// talks to an agent directly using an admin key and covers every agent
// endpoint in the API guide. It is built on pkg/client.
package main

import (
	"flag"
	"os"

	"github.com/RestlessDev/simple-container-agent/internal/cli"
)

func main() {
	os.Exit(newApp().Run(os.Args[1:], os.Stdout, os.Stderr))
}

func newApp() *cli.App {
	// Global flags shared by every command that talks to an agent. They
	// may appear before the subcommand (scactl --agent URL info) or after
	// it (scactl info --agent URL).
	globalFS := flag.NewFlagSet("scactl", flag.ContinueOnError)
	globalFS.StringVar(&global.agent, "agent", "", "agent base URL, e.g. https://10.77.0.7:8443")
	globalFS.StringVar(&global.keyDir, "key-dir", "", "directory holding the client cert/key and sign key")
	globalFS.StringVar(&global.agentPin, "agent-pin", "", "agent TLS SPKI pin (sha256:<hex>)")
	return &cli.App{
		Name:   "scactl",
		Global: globalFS,
		Commands: []cli.Command{
			{Name: "keygen", Usage: "generate a client cert/key + sign key for direct-admin mode", Run: keygenCmd},
			{Name: "info", Usage: "GET /v1/agent/info", Run: agentCmd("info")},
			{Name: "health", Usage: "GET /v1/agent/health", Run: agentCmd("health")},
			{Name: "capacity", Usage: "GET /v1/agent/capacity", Run: agentCmd("capacity")},
			{Name: "wireguard", Usage: "GET /v1/agent/wireguard", Run: agentCmd("wireguard")},
			{Name: "rotate-key", Usage: "POST /v1/agent/rotate-key", Run: rotateKeyCmd},
			{Name: "upgrade", Usage: "POST /v1/agent/upgrade", Run: upgradeCmd},
			{Name: "host-restart", Usage: "GET /v1/agent/host-restart; --at TIME moves it (PUT)", Run: hostRestartCmd},
			{Name: "decommission", Usage: "POST /v1/agent/decommission", Run: decommissionCmd},
			{Name: "deploy", Usage: "POST /v1/deployments", Run: deployCmd},
			{Name: "validate", Usage: "POST /v1/compose/validate", Run: validateCmd},
			{Name: "dry-run", Usage: "POST /v1/deployments?dry_run=true", Run: dryRunCmd},
			{Name: "ls", Usage: "GET /v1/deployments", Run: lsCmd},
			{Name: "get", Usage: "GET /v1/deployments/{id}", Run: getCmd},
			{Name: "logs", Usage: "GET /v1/deployments/{id}/logs", Run: logsCmd},
			{Name: "stop", Usage: "POST /v1/deployments/{id}/stop", Run: lifecycleCmd("stop")},
			{Name: "start", Usage: "POST /v1/deployments/{id}/start", Run: lifecycleCmd("start")},
			{Name: "restart", Usage: "POST /v1/deployments/{id}/restart", Run: lifecycleCmd("restart")},
			{Name: "redeploy", Usage: "POST /v1/deployments/{id}/redeploy", Run: redeployCmd},
			{Name: "delete", Usage: "DELETE /v1/deployments/{id}", Run: deleteCmd},
			{Name: "exec", Usage: "POST /v1/deployments/{id}/exec", Run: execCmd},
			{Name: "hostnames", Usage: "hostnames ls|get|set", Run: hostnamesCmd},
			{Name: "metrics", Usage: "GET /v1/metrics", Run: metricsCmd},
			{Name: "events", Usage: "GET /v1/events", Run: eventsCmd},
			{Name: "network", Usage: "PUT /v1/agent/network", Run: networkCmd},
			{Name: "config", Usage: "PUT /v1/agent/config", Run: configCmd},
			{Name: "webhooks", Usage: "PUT /v1/agent/webhooks", Run: webhooksCmd},
			{Name: "wg", Usage: "wg proxy-config", Run: wgCmd},
			{Name: "backup", Usage: "backup create|ls|discover|rm|verify", Run: backupCmd},
			{Name: "restore", Usage: "POST /v1/deployments (restore_from)", Run: restoreCmd},
			{Name: "backup-targets", Usage: "PUT /v1/agent/backup-targets", Run: backupTargetsCmd},
		},
	}
}
