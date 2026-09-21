// SPDX-License-Identifier: Apache-2.0

package sys

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestExecRunner_CapturesStdoutStderr(t *testing.T) {
	r := NewExecRunner()
	res, err := r.Run(context.Background(), Cmd{Name: "sh", Args: []string{"-c", "echo out; echo err 1>&2"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", res.ExitCode)
	}
	if got, want := string(res.Stdout), "out\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got, want := string(res.Stderr), "err\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

func TestExecRunner_NonZeroExitIsNotAnError(t *testing.T) {
	r := NewExecRunner()
	res, err := r.Run(context.Background(), Cmd{Name: "sh", Args: []string{"-c", "exit 3"}})
	if err != nil {
		t.Fatalf("non-zero exit should not be an error, got %v", err)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", res.ExitCode)
	}
}

func TestExecRunner_ContextCancelKillsProcess(t *testing.T) {
	r := NewExecRunner()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, Cmd{Name: "sh", Args: []string{"-c", "sleep 30"}})
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("process did not die after context cancel")
	}
}

func TestExecRunner_MissingBinaryReturnsError(t *testing.T) {
	r := NewExecRunner()
	_, err := r.Run(context.Background(), Cmd{Name: "definitely-not-a-real-binary-xyz"})
	if err == nil {
		t.Fatal("expected error for missing binary")
	}
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("err = %v, want exec.ErrNotFound", err)
	}
}

func TestExecRunner_OutputCapped(t *testing.T) {
	r := NewExecRunner()
	res, err := r.Run(context.Background(), Cmd{Name: "sh", Args: []string{"-c", "head -c 20000000 /dev/zero"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) > 8<<20 {
		t.Fatalf("stdout = %d bytes, want capped at 8 MiB", len(res.Stdout))
	}
	if !strings.Contains(string(res.Stderr), "[output truncated]") {
		t.Fatalf("stderr should contain the truncation note, got %q", res.Stderr)
	}
}
