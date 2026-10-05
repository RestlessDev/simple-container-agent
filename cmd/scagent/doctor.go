// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/RestlessDev/simple-container-agent/internal/app"
	"github.com/RestlessDev/simple-container-agent/internal/config"
)

// doctorCmd implements `scagent doctor` (guide §4.2): run the
// non-destructive diagnostic checks and print one line per check.
func doctorCmd(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/scagent/scagent.yaml", "config file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*configPath, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return app.ExitConfig
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	agent, err := app.NewProduction(*cfg, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "doctor: wiring:", err)
		return app.ExitError
	}
	checks := agent.Doctor(context.Background())
	allOK := true
	for _, c := range checks {
		mark := "ok "
		if !c.OK {
			mark = "FAIL"
			allOK = false
		}
		fmt.Printf("%s  %-12s %s\n", mark, c.Name, c.Detail)
	}
	if !allOK {
		return app.ExitError
	}
	return app.ExitOK
}
