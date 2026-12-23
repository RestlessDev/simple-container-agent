// SPDX-License-Identifier: Apache-2.0

// Package oomlog finds out from the kernel log which containers the
// kernel killed for memory.
//
// Podman's OOMKilled flag cannot be relied on for this. On Ubuntu 24.04
// (Podman 4.9, conmon 2.1.10) conmon looks for the container's cgroup when
// it is already gone and leaves the flag false; and a container that
// Podman restarts itself starts again with a cleared flag. The kernel logs
// the kill, with the cgroup, before the process dies.
package oomlog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"sync"
	"syscall"
)

// maxPending bounds the kills remembered for containers nobody asked
// about (they are not managed, or still run).
const maxPending = 4096

// taskCgroup matches the container in the cgroup of the killed process.
// The first libpod name counts: cgroups below it are the container's own.
var taskCgroup = regexp.MustCompile(`^oom-kill:.*?,task_memcg=[^,]*?/libpod-([0-9a-f]{64})`)

// Log follows the kernel log.
type Log struct {
	mu     sync.Mutex
	read   func([]byte) (int, error)
	killed map[string]bool // container id -> killed since last asked
}

// Open follows the kernel log at path (/dev/kmsg) from its end on.
func Open(path string) (*Log, error) {
	// Not os.Open: its reads would wait for the next record.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if _, err := syscall.Seek(fd, 0, io.SeekEnd); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("seek %s: %w", path, err)
	}
	return &Log{
		read:   func(b []byte) (int, error) { return syscall.Read(fd, b) },
		killed: map[string]bool{},
	}, nil
}

// Killed reports whether the kernel killed a process of the container for
// memory since the last call for it (or since Open).
func (l *Log) Killed(containerID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drain()
	killed := l.killed[containerID]
	delete(l.killed, containerID)
	return killed
}

// drain reads the records written since the last call.
func (l *Log) drain() {
	buf := make([]byte, 8192) // the kernel's limit for one record
	for {
		n, err := l.read(buf)
		if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EPIPE) {
			continue // EPIPE: records were overwritten; read on from the oldest
		}
		if err != nil || n <= 0 {
			return
		}
		for line := range bytes.Lines(buf[:n]) {
			if id := killedContainer(line); id != "" {
				if len(l.killed) >= maxPending {
					clear(l.killed)
				}
				l.killed[id] = true
			}
		}
	}
}

// killedContainer returns the container an OOM kill record is about, or
// "". A record is "priority,sequence,time,flags;message".
func killedContainer(line []byte) string {
	head, msg, _ := bytes.Cut(line, []byte(";"))
	prio, _, _ := bytes.Cut(head, []byte(","))
	// From 8 on the record has a facility: a program wrote it.
	if p, err := strconv.Atoi(string(prio)); err != nil || p > 7 {
		return ""
	}
	if m := taskCgroup.FindSubmatch(msg); m != nil {
		return string(m[1])
	}
	return ""
}
