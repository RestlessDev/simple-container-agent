// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestRunDispatchesToSubcommand(t *testing.T) {
	var got []string
	app := &App{
		Name: "test",
		Commands: []Command{
			{Name: "hello", Usage: "say hello", Run: func(args []string, stdout, stderr io.Writer) int {
				got = append(got, args...)
				return 0
			}},
		},
	}
	var out, errb bytes.Buffer
	code := app.Run([]string{"hello", "a", "b"}, &out, &errb)
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("args = %v, want [a b]", got)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	app := &App{Name: "test", Commands: []Command{{Name: "hello", Usage: "say hello"}}}
	var out, errb bytes.Buffer
	code := app.Run([]string{"nope"}, &out, &errb)
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "unknown command") {
		t.Fatalf("stderr = %q, want unknown command", errb.String())
	}
}

func TestRunNoCommandPrintsHelp(t *testing.T) {
	app := &App{Name: "test", Commands: []Command{{Name: "hello", Usage: "say hello"}}}
	var out, errb bytes.Buffer
	code := app.Run(nil, &out, &errb)
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "usage: test <command>") {
		t.Fatalf("stderr = %q, want usage line", errb.String())
	}
	if !strings.Contains(errb.String(), "hello") {
		t.Fatalf("stderr = %q, want hello command listed", errb.String())
	}
}

func TestNewFlagSetReturnsErrorOnBadFlag(t *testing.T) {
	var errb bytes.Buffer
	fs := NewFlagSet("test", &errb)
	if err := fs.Parse([]string{"-nope"}); err == nil {
		t.Fatal("expected parse error")
	}
}
