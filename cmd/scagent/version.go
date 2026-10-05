// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/version"
)

// versionCmd implements `scagent version`.
func versionCmd(args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmt.Printf("scagent %s\n", version.String())
	return 0
}
