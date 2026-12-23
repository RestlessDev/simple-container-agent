// SPDX-License-Identifier: Apache-2.0

// Command coverage keeps test coverage from dropping. It compares a cover
// profile with the committed floor of each package:
//
//	coverage [-update] coverage.out hack/coverage/floors.txt
//
// A package below its floor fails, and so does a package without a floor
// that covers less than the minimum for new code. -update raises the floors
// to what the profile reaches; it never lowers one.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

const (
	modulePrefix = "github.com/RestlessDev/simple-container-agent/"
	// newPackageFloor is the minimum for a package that has no floor yet.
	newPackageFloor = 80
	// slack is what -update leaves between the coverage and the floor:
	// tests that depend on timing do not cover the same lines every run.
	slack = 0.5
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	update := fs.Bool("update", false, "raise the floors to the current coverage")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: coverage [-update] <profile> <floors file>")
		return 2
	}
	problems, err := check(fs.Arg(0), fs.Arg(1), *update, stdout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "coverage:", err)
		return 1
	}
	for _, p := range problems {
		_, _ = fmt.Fprintln(stderr, "coverage:", p)
	}
	if len(problems) > 0 {
		return 1
	}
	return 0
}

func check(profilePath, floorsPath string, update bool, stdout io.Writer) (problems []string, err error) {
	// #nosec G304 -- a developer tool reads the files it is given.
	text, err := os.ReadFile(floorsPath)
	if err != nil {
		return nil, err
	}
	floors, err := parseFloors(string(text))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", floorsPath, err)
	}
	// #nosec G304 -- a developer tool reads the files it is given.
	f, err := os.Open(profilePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	packages, err := readProfile(f, floors.excluded)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", profilePath, err)
	}

	var all count
	for _, pkg := range slices.Sorted(maps.Keys(packages)) {
		c := packages[pkg]
		all.covered += c.covered
		all.total += c.total
		floor, known := floors.percent[pkg]
		switch {
		case !known && c.percent() < newPackageFloor:
			problems = append(problems, fmt.Sprintf("%s covers %.1f%%; a new package needs %d%%", pkg, c.percent(), newPackageFloor))
		case c.percent() < float64(floor):
			problems = append(problems, fmt.Sprintf("%s covers %.1f%%, below its floor of %d%%; add tests for what changed", pkg, c.percent(), floor))
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(floors.percent)) {
		if _, ok := packages[pkg]; !ok && !update {
			problems = append(problems, pkg+" has a floor but no code in the profile; if it was removed, run make cover-update")
		}
	}
	_, _ = fmt.Fprintf(stdout, "coverage: %.1f%% of statements in %d packages\n", all.percent(), len(packages))
	if len(problems) > 0 || !update {
		return problems, nil
	}
	// #nosec G306 -- a file of the repository, not a secret.
	return nil, os.WriteFile(floorsPath, []byte(raise(string(text), floors.percent, packages)), 0o644)
}

type floorsFile struct {
	excluded []string // packages, or files that end in .go
	percent  map[string]int
}

// parseFloors reads "exclude <path>" and "<package> <percent>" lines.
func parseFloors(text string) (floorsFile, error) {
	f := floorsFile{percent: map[string]int{}}
	for i, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case len(fields) == 2 && fields[0] == "exclude":
			f.excluded = append(f.excluded, fields[1])
		case len(fields) == 2:
			n, err := strconv.Atoi(fields[1])
			if err != nil || n < 0 || n > 100 {
				return f, fmt.Errorf("line %d: %q is not a percentage", i+1, fields[1])
			}
			f.percent[fields[0]] = n
		default:
			return f, fmt.Errorf("line %d: want a package and a percentage", i+1)
		}
	}
	return f, nil
}

// raise returns the floors file with its comments and exclusions, every
// floor raised, new packages added and removed ones dropped.
func raise(text string, floors map[string]int, packages map[string]count) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(text, "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "exclude ") {
			b.WriteString(line)
		}
	}
	for _, pkg := range slices.Sorted(maps.Keys(packages)) {
		fmt.Fprintf(&b, "%s %d\n", pkg, max(floors[pkg], int(packages[pkg].percent()-slack)))
	}
	return b.String()
}

// count is a number of statements.
type count struct{ covered, total int }

func (c count) percent() float64 {
	if c.total == 0 {
		return 100
	}
	return 100 * float64(c.covered) / float64(c.total)
}

// readProfile sums a cover profile by package.
func readProfile(r io.Reader, excluded []string) (map[string]count, error) {
	type block struct {
		statements int
		covered    bool
	}
	blocks := map[string]block{} // a block can be listed more than once
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "mode: ") {
			continue
		}
		// <file>:<range> <statements> <runs>
		fields := strings.Fields(line)
		if len(fields) != 3 || !strings.Contains(fields[0], ":") {
			return nil, fmt.Errorf("bad line %q", line)
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, fmt.Errorf("bad line %q", line)
		}
		blocks[fields[0]] = block{n, blocks[fields[0]].covered || fields[2] != "0"}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("no coverage data")
	}
	packages := map[string]count{}
	for id, b := range blocks {
		file, _, _ := strings.Cut(strings.TrimPrefix(id, modulePrefix), ":")
		pkg := path.Dir(file)
		if slices.Contains(excluded, file) || slices.Contains(excluded, pkg) {
			continue
		}
		c := packages[pkg]
		c.total += b.statements
		if b.covered {
			c.covered += b.statements
		}
		packages[pkg] = c
	}
	return packages, nil
}
