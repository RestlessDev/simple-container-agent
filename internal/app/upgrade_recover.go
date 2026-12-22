// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// upgradeJournal records an in-flight agent.upgrade operation so the
// process that runs after the systemd restart (or the watchdog rollback)
// can complete it (task 46). It is written when the operation starts and
// removed when the operation reaches a terminal state.
type upgradeJournal struct {
	OpID string `json:"op"`
	From string `json:"from"`
	To   string `json:"to"`
	// Swapped is set once the binary swap completed, before the restart; a
	// successor process that finds the old binary running afterwards can
	// tell "rolled back" (swapped) from "interrupted before the swap".
	Swapped bool `json:"swapped,omitempty"`
}

func (u *Upgrader) journalPath() string {
	if u.JournalPath != "" {
		return u.JournalPath
	}
	return filepath.Join(u.StagingDir, "upgrade-journal.json")
}

// UpgradeJournalPath is where the agent journals a running upgrade. It is
// in the data dir, not the staging dir: the unit's private /var/tmp is
// deleted when the service stops, and the next process needs it.
func UpgradeJournalPath(dataDir string) string {
	return filepath.Join(dataDir, "upgrade-journal.json")
}

// UpgradeAwaitingVerdict reports whether an upgrade swapped the binary and
// no process has confirmed or rejected it yet. Only then does a failing
// agent mean a failed upgrade; scagent.prev alone does not, because it is
// kept after a successful one.
func UpgradeAwaitingVerdict(dataDir string) bool {
	jn, err := readUpgradeJournal(UpgradeJournalPath(dataDir))
	return err == nil && jn.Swapped
}

func writeUpgradeJournal(path string, jn upgradeJournal) error {
	b, err := json.Marshal(jn)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func readUpgradeJournal(path string) (upgradeJournal, error) {
	var jn upgradeJournal
	b, err := os.ReadFile(path)
	if err != nil {
		return jn, err
	}
	if err := json.Unmarshal(b, &jn); err != nil {
		return jn, err
	}
	return jn, nil
}

func setJournalSwapped(path, opID string) error {
	jn, err := readUpgradeJournal(path)
	if err != nil || jn.OpID != opID {
		return err
	}
	jn.Swapped = true
	return writeUpgradeJournal(path, jn)
}

func clearUpgradeJournal(path, opID string) error {
	jn, err := readUpgradeJournal(path)
	if err != nil || jn.OpID != opID {
		return nil
	}
	return os.Remove(path)
}

// recoverUpgrade finishes an in-flight agent.upgrade operation in the
// newly-started process (task 46). The app calls it after the
// healthy-start steps (state DB, podman ping, firewall apply), i.e. the
// self-test the spec requires before the new binary is accepted. With a
// journaled, still-unfinished operation:
//
//   - the current version equals the journal's target → the new binary
//     is healthy: mark the operation succeeded and emit the
//     agent.upgraded event;
//   - the current version is not the target and the swap had completed
//     → the upgrade was rolled back (watchdog or restart-failure path):
//     fail the operation with details.rolled_back;
//   - otherwise the upgrade died before the swap → fail as interrupted.
//
// A stale journal whose operation is already finished is removed.
// Recovery is best-effort: callers log errors and continue.
func recoverUpgrade(ctx context.Context, opsSvc *ops.Service, bus *events.Bus,
	journalPath, curVersion string, log *slog.Logger) error {
	jn, err := readUpgradeJournal(journalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("app: read upgrade journal: %w", err)
	}
	unfinished, err := opsSvc.ListUnfinished(ctx)
	if err != nil {
		return fmt.Errorf("app: list unfinished operations: %w", err)
	}
	var op *apitypes.Operation
	for i := range unfinished {
		if unfinished[i].ID == jn.OpID && unfinished[i].Kind == apitypes.OpAgentUpgrade {
			op = &unfinished[i]
			break
		}
	}
	if op == nil {
		return cleanupJournal(journalPath)
	}
	switch {
	case curVersion == jn.To:
		res := map[string]string{"from": jn.From, "to": jn.To}
		if err := opsSvc.Succeed(ctx, op.ID, res); err != nil {
			return fmt.Errorf("app: succeed upgraded operation: %w", err)
		}
		if bus != nil {
			data, _ := json.Marshal(res)
			bus.Publish(events.Event{
				Type: apitypes.EventAgentUpgraded,
				Time: time.Now().UTC(),
				Data: data,
			})
		}
		if log != nil {
			log.Info("agent upgraded; operation completed after restart",
				"op", op.ID, "from", jn.From, "to", jn.To)
		}
	case jn.Swapped:
		if err := opsSvc.FailWithResult(ctx, op.ID,
			apierr.NewCode(apierr.Internal, "self-update failed after the binary swap; rolled back"),
			map[string]any{"rolled_back": true}); err != nil {
			return fmt.Errorf("app: fail rolled-back operation: %w", err)
		}
		if log != nil {
			log.Warn("agent upgrade rolled back", "op", op.ID, "from", jn.From, "to", jn.To)
		}
	default:
		if err := opsSvc.Fail(ctx, op.ID,
			apierr.NewCode(apierr.Internal, "self-update was interrupted before the binary swap")); err != nil {
			return fmt.Errorf("app: fail interrupted operation: %w", err)
		}
		if log != nil {
			log.Warn("agent upgrade interrupted", "op", op.ID, "from", jn.From, "to", jn.To)
		}
	}
	return cleanupJournal(journalPath)
}

func cleanupJournal(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("app: remove upgrade journal: %w", err)
	}
	return nil
}
