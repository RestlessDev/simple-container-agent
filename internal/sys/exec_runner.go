// SPDX-License-Identifier: Apache-2.0

package sys

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

// maxOutput is the per-stream capture cap for ExecRunner.
const maxOutput = 8 << 20

// ExecRunner runs commands with exec.CommandContext, capturing stdout and
// stderr into bounded buffers. It never inherits the parent environment:
// commands start from a minimal PATH/LANG and get c.Env appended, so
// behavior is identical under systemd and in tests.
type ExecRunner struct{}

// NewExecRunner returns an ExecRunner.
func NewExecRunner() *ExecRunner { return &ExecRunner{} }

// Run executes c and returns its output. A non-zero exit code is not an
// error; only failures to start the process, context cancellation, or
// timeouts are.
func (r *ExecRunner) Run(ctx context.Context, c Cmd) (Result, error) {
	// #nosec G204 -- ExecRunner is the single sanctioned place to run
	// commands; callers pass fixed argv, never user input.
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Env = append([]string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
	}, c.Env...)
	cmd.Dir = c.Dir
	if c.Stdin != nil {
		cmd.Stdin = c.Stdin
	}
	cmd.WaitDelay = 2 * time.Second

	var stdout, stderr boundedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if stdout.truncated || stderr.truncated {
		stderr.buf.WriteString("\n[output truncated]")
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Result{}, ctxErr
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: ee.ExitCode()}, nil
		}
		return Result{}, err
	}
	return Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), ExitCode: 0}, nil
}

// boundedBuffer captures up to maxOutput bytes, discarding the rest and
// remembering that truncation happened (the note is written to stderr by
// ExecRunner, not into the truncated stream).
type boundedBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := maxOutput - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			b.buf.Write(p[:remaining])
		} else {
			b.buf.Write(p)
		}
	}
	if n > remaining {
		b.truncated = true
	}
	return n, nil
}

func (b *boundedBuffer) Bytes() []byte { return b.buf.Bytes() }
