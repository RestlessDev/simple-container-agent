// SPDX-License-Identifier: Apache-2.0

package hostrestart

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Linux is the real host. Root prefixes every path (tests).
type Linux struct {
	Root string
	Run  sys.Runner
}

// RestartNeeded reads the flag Debian and Ubuntu packages leave (the
// kernel, libc, systemd and others): /run/reboot-required, with the package
// names in reboot-required.pkgs.
func (l Linux) RestartNeeded() (bool, []string) {
	if _, err := os.Stat(filepath.Join(l.Root, "/run/reboot-required")); err != nil {
		return false, nil
	}
	b, _ := os.ReadFile(filepath.Join(l.Root, "/run/reboot-required.pkgs"))
	pkgs := strings.Fields(string(b))
	slices.Sort(pkgs)
	return true, slices.Compact(pkgs)
}

// BootID reads the kernel's random id of this boot.
func (l Linux) BootID() (string, error) {
	b, err := os.ReadFile(filepath.Join(l.Root, "/proc/sys/kernel/random/boot_id"))
	return strings.TrimSpace(string(b)), err
}

// BootTime reads btime from /proc/stat; zero when it cannot.
func (l Linux) BootTime() time.Time {
	b, _ := os.ReadFile(filepath.Join(l.Root, "/proc/stat"))
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if s, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(s, 0)
			}
		}
	}
	return time.Time{}
}

// PackagesBusy asks whether another process holds dpkg's lock.
func (l Linux) PackagesBusy() bool {
	f, err := os.Open(filepath.Join(l.Root, "/var/lib/dpkg/lock-frontend"))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk); err != nil {
		return false
	}
	return lk.Type != syscall.F_UNLCK
}

// Restart asks systemd to restart the host.
func (l Linux) Restart(ctx context.Context) error {
	res, err := l.Run.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"--no-block", "reboot"}})
	if err != nil {
		return err
	}
	// Killed by a signal (-1) means the shutdown has begun.
	if res.ExitCode > 0 {
		return fmt.Errorf("systemctl reboot: exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// Stopping reports that systemd is shutting the host down.
func (l Linux) Stopping(ctx context.Context) bool {
	// Exits non-zero in every state but "running"; the word is the answer.
	res, err := l.Run.Run(ctx, sys.Cmd{Name: "systemctl", Args: []string{"is-system-running"}})
	return err == nil && strings.TrimSpace(string(res.Stdout)) == "stopping"
}
