// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestRunBackupHooks(t *testing.T) {
	env := newTestEngine(t)
	req := withProfile(happyReq(), "db", func(o *apitypes.ServiceOverlay) {
		o.BackupHooks = &apitypes.BackupHooks{
			Pre:  []string{"sh", "-c", "pg_dump -U postgres app > /var/lib/postgresql/data/dump.sql"},
			Post: []string{"rm", "-f", "/var/lib/postgresql/data/dump.sql"},
		}
	})
	if op := createAndWait(t, env, req); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %s %s", op.State, op.ErrorJSON)
	}
	ctx := context.Background()
	if err := env.e.RunBackupHooks(ctx, "app-1", "pre"); err != nil {
		t.Fatal(err)
	}
	if err := env.e.RunBackupHooks(ctx, "app-1", "post"); err != nil {
		t.Fatal(err)
	}
	calls := env.fake.ExecCalls()
	if len(calls) != 2 || calls[0].Argv[0] != "sh" || calls[1].Argv[0] != "rm" {
		t.Fatalf("exec calls = %+v", calls)
	}

	// A failing pre hook is an error naming the service and exit code.
	dbID := containerIDFor(t, env, "app-1", "db")
	env.fake.SetExecResult(dbID, podman.ExecResult{ExitCode: 3, Stderr: []byte("pg_dump: connection refused")})
	err := env.e.RunBackupHooks(ctx, "app-1", "pre")
	if err == nil || !strings.Contains(err.Error(), "db pre hook exited 3") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v", err)
	}
}
