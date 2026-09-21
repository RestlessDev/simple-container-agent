// SPDX-License-Identifier: Apache-2.0

// Package sys provides the process-execution and time abstractions that the
// rest of the project must use instead of calling exec.Command, time.Now,
// time.Sleep or crypto/rand directly. It also ships the fakes used in tests.
package sys

import (
	"context"
	"io"
	"time"
)

// Cmd describes a process to run.
type Cmd struct {
	Name  string
	Args  []string
	Stdin io.Reader
	Env   []string
	Dir   string
}

// Result is the outcome of a completed command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner executes commands. Production code uses ExecRunner; tests use
// FakeRunner.
type Runner interface {
	Run(ctx context.Context, c Cmd) (Result, error)
}

// Clock is the injectable time source. Production code uses RealClock;
// tests use FakeClock.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
	NewTicker(d time.Duration) Ticker
}

// Ticker is the minimal ticker interface exposed by Clock.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}
