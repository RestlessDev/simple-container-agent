// SPDX-License-Identifier: Apache-2.0

// Package cli provides a tiny subcommand dispatcher shared by the
// operator and development binaries. It deliberately avoids cobra: each
// command is a func(args []string, stdout, stderr io.Writer) int that is
// directly testable, and flag parsing uses the stdlib flag package.
package cli

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Command is one subcommand.
type Command struct {
	// Name is the subcommand name, e.g. "deploy".
	Name string
	// Usage is a one-line description shown in help.
	Usage string
	// Run executes the command. It returns a process exit code.
	Run func(args []string, stdout, stderr io.Writer) int
}

// App is a set of subcommands with a shared global flag set.
type App struct {
	// Name is the program name for help output.
	Name string
	// Global is the flag set parsed before the subcommand (may be nil).
	Global *flag.FlagSet
	// Commands is the subcommand table.
	Commands []Command
}

// Run dispatches args (excluding the program name) to a subcommand and
// returns the exit code. It prints help and returns 2 on an unknown
// command or a missing command. If a.Global is set, it is parsed first
// (flags may appear before the subcommand name).
func (a *App) Run(args []string, stdout, stderr io.Writer) int {
	if a.Global != nil {
		// Parse leading global flags (everything up to the first
		// non-flag argument, which is the subcommand name).
		rest, err := parseGlobal(a.Global, args)
		if err != nil {
			return 2
		}
		args = rest
	}
	if len(args) == 0 {
		a.printHelp(stderr)
		return 2
	}
	name := args[0]
	rest := args[1:]
	for _, c := range a.Commands {
		if c.Name == name {
			if c.Run == nil {
				fmt.Fprintf(stderr, "%s: %s: not implemented\n", a.Name, name)
				return 2
			}
			return c.Run(rest, stdout, stderr)
		}
	}
	fmt.Fprintf(stderr, "%s: unknown command %q\n", a.Name, name)
	a.printHelp(stderr)
	return 2
}

// parseGlobal parses leading flags from args using fs, stopping at the
// first non-flag argument (the subcommand name). It returns the remaining
// args. Only flags registered on fs are consumed; an unknown flag stops
// parsing (it belongs to the subcommand).
func parseGlobal(fs *flag.FlagSet, args []string) ([]string, error) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			break
		}
		name := strings.TrimLeft(arg, "-")
		hasValue := false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
			hasValue = true
		}
		f := fs.Lookup(name)
		if f == nil {
			break
		}
		// Consume the flag and, if it takes a value, the following
		// argument, in a single Parse call.
		n := 1
		if !hasValue && !isBoolFlag(f) {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("flag needs an argument: -%s", name)
			}
			n = 2
		}
		if err := fs.Parse(args[i : i+n]); err != nil {
			return nil, err
		}
		i += n
	}
	return args[i:], nil
}

// isBoolFlag reports whether f is a boolean flag.
func isBoolFlag(f *flag.Flag) bool {
	bv, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && bv.IsBoolFlag()
}

// printHelp writes the command list to w.
func (a *App) printHelp(w io.Writer) {
	fmt.Fprintf(w, "usage: %s <command> [flags]\n\ncommands:\n", a.Name)
	cmds := append([]Command(nil), a.Commands...)
	sort.Slice(cmds, func(i, j int) bool { return cmds[i].Name < cmds[j].Name })
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-16s %s\n", c.Name, c.Usage)
	}
}

// NewFlagSet returns a flag set that writes usage to stderr and returns
// an error instead of exiting on parse failure (so Run can return 2).
func NewFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}
