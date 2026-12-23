// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestRunGlobalFlags(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		code    int
		url     string
		verbose bool
		rest    []string
	}{
		{"none", []string{"do", "x"}, 0, "", false, []string{"x"}},
		{"separate value", []string{"--url", "u", "do"}, 0, "u", false, nil},
		{"joined value and bool", []string{"-url=u", "-v", "do", "x"}, 0, "u", true, []string{"x"}},
		{"flags after the command are its own", []string{"do", "-v"}, 0, "", false, []string{"-v"}},
		{"double dash ends them", []string{"-v", "--", "do"}, 0, "", true, nil},
		{"missing value", []string{"--url"}, 2, "", false, nil},
		{"bad value", []string{"-v=maybe", "do"}, 2, "", false, nil},
		{"unknown flag is no command", []string{"--nope", "do"}, 2, "", false, nil},
		{"no command", []string{"-v"}, 2, "", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := NewFlagSet("test", io.Discard)
			url, verbose := fs.String("url", "", ""), fs.Bool("v", false, "")
			var rest []string
			app := &App{Name: "test", Global: fs, Commands: []Command{{Name: "do", Run: func(args []string, _, _ io.Writer) int {
				rest = args
				return 0
			}}}}
			if code := app.Run(tc.args, io.Discard, io.Discard); code != tc.code {
				t.Fatalf("code = %d, want %d", code, tc.code)
			}
			if *url != tc.url || *verbose != tc.verbose || !slices.Equal(rest, tc.rest) {
				t.Fatalf("url=%q v=%v rest=%q", *url, *verbose, rest)
			}
		})
	}
}

func TestRunCommandWithoutImplementation(t *testing.T) {
	var errb bytes.Buffer
	app := &App{Name: "test", Commands: []Command{{Name: "later"}}}
	if code := app.Run([]string{"later"}, io.Discard, &errb); code != 2 || !strings.Contains(errb.String(), "not implemented") {
		t.Fatalf("code = %d, stderr = %q", code, errb.String())
	}
}

func TestHelpIsSorted(t *testing.T) {
	var errb bytes.Buffer
	(&App{Name: "test", Commands: []Command{{Name: "zeta"}, {Name: "alpha"}}}).Run(nil, io.Discard, &errb)
	if out := errb.String(); strings.Index(out, "alpha") > strings.Index(out, "zeta") {
		t.Fatalf("not sorted:\n%s", out)
	}
}
