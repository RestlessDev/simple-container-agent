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
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/secret"
)

// registerCmd implements `scagent register` (guide §5.1-§5.2): resolve
// the setup code (flags > SCA_SETUP_CODE > /etc/scagent/setup-code),
// run the registration flow, and exit 0 on success.
func registerCmd(args []string) int {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/scagent/config.yaml", "config file path")
	cpURL := fs.String("cp-url", "", "control-plane base URL (https)")
	token := fs.String("token", "", "one-time bootstrap token")
	pin := fs.String("cp-pin", "", "control-plane TLS SPKI pin (sha256:<hex>)")
	setupCode := fs.String("setup-code", "", "setup code (sca1....)")
	allowInsecure := fs.Bool("allow-insecure-cp", false, "accept http:// CP (development only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	in, err := register.ResolveInput(register.Flags{
		CPURL:           *cpURL,
		Token:           secret.String(*token),
		Pin:             *pin,
		SetupCode:       *setupCode,
		AllowInsecureCP: *allowInsecure,
	}, os.Getenv, register.OSFS{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "register:", err)
		return 1
	}
	if in.DevMode {
		fmt.Fprintln(os.Stderr, "register: WARNING: --allow-insecure-cp is set; the CP connection is NOT encrypted")
	}
	cfg, err := config.Load(*configPath, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return app.ExitConfig
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	agent, err := app.NewProduction(*cfg, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "register:", err)
		return app.ExitError
	}
	res, err := agent.Register(context.Background(), in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "register:", err)
		if err == register.ErrAlreadyRegistered {
			return 0
		}
		return 1
	}
	fmt.Printf("register: registered agent %s (tunnel %s, mode %s)\n",
		res.AgentID, res.Tunnel.IP, res.Tunnel.Mode)
	fmt.Printf("register: heartbeat every %ds, webhook %s\n",
		res.HeartbeatIntervalS, res.WebhookURL)
	return 0
}
