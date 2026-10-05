// SPDX-License-Identifier: Apache-2.0

// Command fakecp is a standalone control plane for development and
// testing (task 41). It serves the agent-facing register/heartbeat/config
// endpoints (via pkg/cpkit) plus an admin API, issues setup codes, and
// delivers webhooks. It is the standalone counterpart to the in-process
// internal/testutil/fakecp used by unit tests.
package main

import (
	"os"

	"github.com/RestlessDev/simple-container-agent/internal/cli"
)

func main() {
	os.Exit(newApp().Run(os.Args[1:], os.Stdout, os.Stderr))
}

func newApp() *cli.App {
	return &cli.App{
		Name: "fakecp",
		Commands: []cli.Command{
			{Name: "serve", Usage: "run the control-plane server", Run: serveCmd},
			{Name: "code", Usage: "issue a setup code", Run: codeCmd},
			{Name: "agents", Usage: "list registered agents", Run: agentsCmd},
		},
	}
}
