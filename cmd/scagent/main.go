// SPDX-License-Identifier: Apache-2.0

// Command scagent is the simple-container-agent daemon. This initial
// scaffold only implements the "version" subcommand; task 38 replaces it
// with the full agent wiring.
package main

import (
	"fmt"
	"os"

	"github.com/RestlessDev/simple-container-agent/code/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("scagent %s\n", version.String())
	case "register":
		os.Exit(registerCmd(os.Args[2:]))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: scagent <command>")
	fmt.Fprintln(os.Stderr, "commands: version")
	os.Exit(2)
}
