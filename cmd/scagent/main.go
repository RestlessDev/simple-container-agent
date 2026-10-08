// SPDX-License-Identifier: Apache-2.0

// Command scagent is the simple-container-agent daemon (task 38):
// run, register, doctor, version and config check.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "run":
		os.Exit(runCmd(os.Args[2:]))
	case "register":
		os.Exit(registerCmd(os.Args[2:]))
	case "doctor":
		os.Exit(doctorCmd(os.Args[2:]))
	case "version":
		os.Exit(versionCmd(os.Args[2:]))
	case "config":
		os.Exit(configCmd(os.Args[2:]))
	case "admin-key":
		os.Exit(adminKeyCmd(os.Args[2:]))
	case "update":
		os.Exit(updateCmd(os.Args[2:]))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: scagent <command>")
	fmt.Fprintln(os.Stderr, "commands: run, register, doctor, version, config check, admin-key add, update")
	os.Exit(2)
}
