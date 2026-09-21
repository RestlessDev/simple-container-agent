// SPDX-License-Identifier: Apache-2.0

package sys

import (
	"context"
	"strings"
	"testing"
)

func TestFakeRunner_MatchesLongestPrefix(t *testing.T) {
	f := NewFakeRunner()
	f.On("nft", "add", "rule").Return(Result{Stdout: []byte("short")}, nil)
	f.On("nft", "add", "rule", "inet", "scagent").Return(Result{Stdout: []byte("long")}, nil)

	res, err := f.Run(context.Background(), Cmd{Name: "nft", Args: []string{"add", "rule", "inet", "scagent", "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(res.Stdout), "long"; got != want {
		t.Fatalf("stdout = %q, want %q (longest prefix should win)", got, want)
	}

	res, err = f.Run(context.Background(), Cmd{Name: "nft", Args: []string{"add", "rule", "other"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(res.Stdout), "short"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestFakeRunner_UnmatchedCommandFailsLoudly(t *testing.T) {
	f := NewFakeRunner()
	_, err := f.Run(context.Background(), Cmd{Name: "podman", Args: []string{"ps"}})
	if err == nil {
		t.Fatal("expected error for unmatched command")
	}
	if !strings.Contains(err.Error(), "podman") || !strings.Contains(err.Error(), "ps") {
		t.Fatalf("error %q should mention the command and its args", err)
	}
}

func TestFakeRunner_RecordsCalls(t *testing.T) {
	f := NewFakeRunner()
	f.On("echo").Return(Result{}, nil)
	_, _ = f.Run(context.Background(), Cmd{Name: "echo", Args: []string{"a"}})
	_, _ = f.Run(context.Background(), Cmd{Name: "echo", Args: []string{"b"}})
	if len(f.Calls) != 2 {
		t.Fatalf("Calls = %d, want 2", len(f.Calls))
	}
	if f.Calls[0].Args[0] != "a" || f.Calls[1].Args[0] != "b" {
		t.Fatalf("calls recorded out of order: %+v", f.Calls)
	}
}

func TestFakeRunner_ReturnOnceThenFallthrough(t *testing.T) {
	f := NewFakeRunner()
	f.On("true").ReturnOnce(Result{Stdout: []byte("once")}, nil).Return(Result{Stdout: []byte("always")}, nil)

	for i, want := range []string{"once", "always", "always"} {
		res, err := f.Run(context.Background(), Cmd{Name: "true"})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(res.Stdout); got != want {
			t.Fatalf("call %d: stdout = %q, want %q", i, got, want)
		}
	}
}
