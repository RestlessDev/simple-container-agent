// SPDX-License-Identifier: Apache-2.0

package app

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/config"
)

func TestAtRestKeyPath_PersistSecrets(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.DataDir = t.TempDir()
	cfg.Agent.RuntimeDir = t.TempDir()
	log := slog.New(slog.DiscardHandler)
	if p := atRestKeyPath(cfg, log); p != filepath.Join(cfg.Agent.DataDir, "atrest.key") {
		t.Fatalf("default = %s, want the data dir", p)
	}
	persisted := filepath.Join(cfg.Agent.DataDir, "atrest.key")
	if err := os.WriteFile(persisted, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Features.PersistSecrets = false
	if p := atRestKeyPath(cfg, log); p != filepath.Join(cfg.Agent.RuntimeDir, "atrest.key") {
		t.Fatalf("persist_secrets=false = %s, want the runtime dir", p)
	}
	if _, err := os.Stat(persisted); !os.IsNotExist(err) {
		t.Fatal("the persisted key must be removed when persist_secrets is false")
	}
}
