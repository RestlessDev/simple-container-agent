// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// profile builds a cover profile; each package has 100 statements, of which
// the given number is covered.
func profile(packages map[string]int) string {
	var b strings.Builder
	b.WriteString("mode: atomic\n")
	for pkg, covered := range packages {
		fmt.Fprintf(&b, "%s%s/a.go:1.1,2.2 %d 7\n", modulePrefix, pkg, covered)
		fmt.Fprintf(&b, "%s%s/a.go:3.1,4.2 %d 0\n", modulePrefix, pkg, 100-covered)
	}
	return b.String()
}

// runWith runs the command on the given files and returns its exit code,
// output and the floors file afterwards.
func runWith(t *testing.T, profile, floors string, flags ...string) (code int, out, after string) {
	t.Helper()
	dir := t.TempDir()
	p, f := filepath.Join(dir, "coverage.out"), filepath.Join(dir, "floors.txt")
	for name, content := range map[string]string{p: profile, f: floors} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	code = run(append(flags, p, f), &buf, &buf)
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return code, buf.String(), string(b)
}

func TestCheck(t *testing.T) {
	for name, c := range map[string]struct {
		packages map[string]int
		floors   string
		want     string // in the output; "" when the check passes
	}{
		"at the floor":     {map[string]int{"internal/a": 70}, "internal/a 70", ""},
		"above the floor":  {map[string]int{"internal/a": 90}, "internal/a 70", ""},
		"below the floor":  {map[string]int{"internal/a": 69}, "internal/a 70", "internal/a covers 69.0%, below its floor of 70%"},
		"new and covered":  {map[string]int{"internal/a": 80}, "", ""},
		"new and untested": {map[string]int{"internal/a": 79}, "", "internal/a covers 79.0%; a new package needs 80%"},
		"removed":          {map[string]int{"internal/a": 80}, "internal/gone 70", "internal/gone has a floor but no code"},
		"excluded package": {map[string]int{"internal/a": 0, "internal/b": 90}, "exclude internal/a # test support", ""},
		"excluded file":    {map[string]int{"internal/a": 0, "internal/b": 90}, "exclude internal/a/a.go", ""},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, after := runWith(t, profile(c.packages), c.floors)
			if (code == 0) != (c.want == "") || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want %q in\n%s", code, c.want, out)
			}
			if after != c.floors {
				t.Errorf("the floors file changed to\n%s", after)
			}
		})
	}
}

func TestCheck_Total(t *testing.T) {
	_, out, _ := runWith(t, profile(map[string]int{"a": 80, "b": 100}), "")
	if !strings.Contains(out, "90.0% of statements in 2 packages") {
		t.Errorf("output = %s", out)
	}
}

func TestUpdate(t *testing.T) {
	floors := "# Floors.\nexclude internal/fake\n\ninternal/gone 50\ninternal/lucky 90\ninternal/up 60\n"
	packages := map[string]int{"internal/up": 88, "internal/lucky": 90, "internal/new": 81, "internal/fake": 0}
	code, out, after := runWith(t, profile(packages), floors, "-update")
	want := "# Floors.\nexclude internal/fake\n\ninternal/lucky 90\ninternal/new 80\ninternal/up 87\n"
	if code != 0 || after != want {
		t.Errorf("exit %d, %s, floors =\n%s\nwant\n%s", code, out, after, want)
	}
	// It is no way around the check.
	packages["internal/up"] = 10
	if code, _, after := runWith(t, profile(packages), floors, "-update"); code != 1 || after != floors {
		t.Errorf("a drop: exit %d, floors =\n%s", code, after)
	}
}

// Packages tested from several test binaries list a block more than once.
func TestReadProfile_RepeatedBlocks(t *testing.T) {
	id := modulePrefix + "a/x.go:1.1,2.2"
	got, err := readProfile(strings.NewReader(id+" 4 0\n"+id+" 4 1\n"+id+" 4 0\n"), nil)
	if err != nil || got["a"] != (count{4, 4}) {
		t.Errorf("counts = %+v, %v", got, err)
	}
	if got := (count{}).percent(); got != 100 {
		t.Errorf("a package without statements = %v%%", got)
	}
}

func TestRun_BadInput(t *testing.T) {
	good := profile(map[string]int{"a": 90})
	for name, c := range map[string][2]string{
		"empty profile":    {"mode: atomic\n", ""},
		"cut profile":      {good + "x/a.go:1.1", ""},
		"not a count":      {"x/a.go:1.1,2.2 many 1", ""},
		"long line":        {strings.Repeat("x", 100_000), ""},
		"not a percentage": {good, "a lots"},
		"too much":         {good, "a 101"},
		"no percentage":    {good, "a"},
	} {
		if code, out, _ := runWith(t, c[0], c[1]); code != 1 {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
	var buf bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing")
	here := "main.go"
	for _, c := range []struct {
		args []string
		want int
	}{{nil, 2}, {[]string{"-bogus"}, 2}, {[]string{here, missing}, 1}, {[]string{missing, os.DevNull}, 1}} {
		if code := run(c.args, &buf, &buf); code != c.want {
			t.Errorf("%q: exit %d, want %d", c.args, code, c.want)
		}
	}
}
