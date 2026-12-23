// SPDX-License-Identifier: Apache-2.0

package oomlog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

var (
	idA = strings.Repeat("a1", 32)
	idB = strings.Repeat("b2", 32)
)

// record is a kernel log record as Ubuntu 24.04 (Podman 4.9, crun,
// systemd cgroups) writes it for an OOM kill in a container.
func record(prefix int, id string) string {
	return fmt.Sprintf("%d,2047,5021342311,-;oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=container,mems_allowed=0,"+
		"oom_memcg=/machine.slice/libpod-%[2]s.scope,task_memcg=/machine.slice/libpod-%[2]s.scope/container,task=tail,pid=2363,uid=0\n", prefix, id)
}

func openLog(t *testing.T, before string) (*Log, func(string)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kmsg")
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return l, func(s string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKilled_ReportsEachKillOnce(t *testing.T) {
	l, write := openLog(t, "")
	if l.Killed(idA) {
		t.Fatal("killed before any record")
	}
	write("6,1,1,-;usb 1-1: new device\n" + record(6, idA) + " SUBSYSTEM=memory\n")
	if l.Killed(idB) {
		t.Fatal("another container reported as killed")
	}
	if !l.Killed(idA) {
		t.Fatal("kill not reported")
	}
	if l.Killed(idA) {
		t.Fatal("the same kill reported twice")
	}
	// The container was restarted under the same id and killed again.
	write(record(6, idA))
	if !l.Killed(idA) {
		t.Fatal("second kill not reported")
	}
}

// What the log held before the agent started belongs to earlier runs.
func TestKilled_IgnoresOlderRecords(t *testing.T) {
	l, _ := openLog(t, record(6, idA))
	if l.Killed(idA) {
		t.Fatal("record from before Open reported")
	}
}

// Programs can write to /dev/kmsg too; their records carry a facility.
func TestKilled_IgnoresUserspaceRecords(t *testing.T) {
	l, write := openLog(t, "")
	write(record(1<<3|6, idA) + "garbage\n" + "x,1;" + record(6, idA)[2:])
	if l.Killed(idA) {
		t.Fatal("record not written by the kernel reported")
	}
}

// A process inside the container chooses the names of the cgroups below
// its own, so only the first libpod scope in the path counts.
func TestKilled_NestedCgroupCannotNameAnotherContainer(t *testing.T) {
	l, write := openLog(t, "")
	write(strings.Replace(record(6, idA), ".scope/container", ".scope/container/libpod-"+idB+".scope", 1))
	if l.Killed(idB) {
		t.Fatal("nested cgroup name taken for the container")
	}
	if !l.Killed(idA) {
		t.Fatal("kill in a nested cgroup not reported for its container")
	}
}

func TestOpen_Missing(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("Open of a missing file succeeded")
	}
}

func TestOpen_NotSeekable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("Open of a pipe succeeded")
	}
}

// The kernel reports records that were overwritten before they were read
// with EPIPE; the records after them must still be read.
func TestKilled_ContinuesAfterLostRecords(t *testing.T) {
	steps := []any{syscall.EINTR, syscall.EPIPE, record(6, idA), syscall.EAGAIN}
	l := &Log{killed: map[string]bool{}, read: func(b []byte) (int, error) {
		s := steps[0]
		steps = steps[1:]
		if err, ok := s.(syscall.Errno); ok {
			return -1, err
		}
		return copy(b, s.(string)), nil
	}}
	if !l.Killed(idA) {
		t.Fatal("record after lost ones not read")
	}
}

// Containers that are never asked about must not grow the memory use.
func TestKilled_Bounded(t *testing.T) {
	l, write := openLog(t, "")
	var b strings.Builder
	for i := range maxPending + 10 {
		b.WriteString(record(6, fmt.Sprintf("%064x", i)))
	}
	write(b.String())
	l.Killed(idA)
	if len(l.killed) > maxPending {
		t.Fatalf("%d kills remembered, want at most %d", len(l.killed), maxPending)
	}
}
