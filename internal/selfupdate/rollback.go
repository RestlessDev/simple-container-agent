// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"errors"
	"os"
	"path/filepath"
)

// Rollback restores the previous agent binary (scagent.prev) over the
// current one, returning the error if either the previous binary is
// missing or the restore fails. The watchdog service and the drain/restart
// failure path both use it; the systemd wiring is covered by install_test.sh.
func Rollback(binDir string) error {
	bin := filepath.Join(binDir, "scagent")
	prev := filepath.Join(binDir, "scagent.prev")
	if _, err := os.Stat(prev); err != nil {
		return errors.New("selfupdate: no previous binary to restore")
	}
	if err := os.Rename(prev, bin); err != nil {
		return err
	}
	_ = os.Chmod(bin, 0o755)
	return nil
}
