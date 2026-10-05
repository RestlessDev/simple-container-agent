// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/app"
	"github.com/RestlessDev/simple-container-agent/internal/config"
)

// runCmd implements `scagent run` (task 38): load the config, build
// the fully wired agent, run the startup order)Skip, and stop cleanly on
// SIGINT/SIGTERM. Exit codes: 0 ok, 1 general, 2 usage, 3 not
// registered, 4 config invalid, 5 identity mismatch.
func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/scagent/scagent.yaml", "config file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*configPath, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return app.ExitConfig
	}

	// Structured logging to stderr and <data_dir>/agent.log (the
	// agent's own logs, guide §10.9).
	level := new(slog.LevelVar)
	level.Set(parseLevel(cfg.LogLevel))
	logFile, err := os.OpenFile(filepath.Join(cfg.Agent.DataDir, "agent.log"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "log file:", err)
		return app.ExitError
	}
	defer logFile.Close()
	handler := slog.NewTextHandler(io.MultiWriter(os.Stderr, logFile), &slog.HandlerOptions{Level: level})
	log := slog.New(handler)

	agent, err := app.NewProduction(*cfg, log)
	if err != nil {
		log.Error("wiring", "err", err)
		return app.ExitError
	}
	agent.SetNotify(sdNotify)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	agent.SetHUP(hup)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := agent.Start(ctx); err != nil {
		switch {
		case err == app.ErrNotRegistered:
			log.Error("not registered; run `scagent register` first")
			return app.ExitUnreg
		case err == app.ErrIdentityMismatch:
			log.Error("identity_mismatch: host ids differ from the registration (cloned VM?)")
			return app.ExitMismatch
		default:
			log.Error("startup", "err", err)
			return app.ExitError
		}
	}
	log.Info("agent ready")

	<-ctx.Done()
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := agent.Stop(shutdownCtx); err != nil {
		log.Error("shutdown", "err", err)
		return app.ExitError
	}
	log.Info("stopped")
	return app.ExitOK
}

// parseLevel parses a slog level name ("" = info).
func parseLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}
