// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// TempStore opens a fresh state.Store in a temp directory with a fake
// clock, and registers cleanup. State tests use their own internal helper
// to avoid an import cycle.
func TempStore(t *testing.T) *state.Store {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
