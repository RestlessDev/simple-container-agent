// SPDX-License-Identifier: Apache-2.0

// Command scagent is the simple-container-agent daemon (task 38):
// run, register, doctor, version and config check.
package main

import (
	"fmt"
	"os"
)

func main() { os.Exit(run(os.Args[1:])) }

// run executes one subcommand and returns the exit code.
func run(args []string) int {
	if len(args) > 0 {
		cmds := map[string]func([]string) int{
			"run": runCmd, "register": registerCmd, "doctor": doctorCmd, "version": versionCmd,
			"config": configCmd, "admin-key": adminKeyCmd, "update": updateCmd,
		}
		if cmd, ok := cmds[args[0]]; ok {
			return cmd(args[1:])
		}
	}
	fmt.Fprintln(os.Stderr, "usage: scagent <command>")
	fmt.Fprintln(os.Stderr, "commands: run, register, doctor, version, config check, admin-key add, update")
	return 2
}
