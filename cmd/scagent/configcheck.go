// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/RestlessDev/simple-container-agent/internal/app"
)

// configCmd implements `scagent config check [path]`: load and
// validate the config, printing each problem with its line number.
func configCmd(args []string) int {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 1 || len(rest) > 2 || rest[0] != "check" {
		fmt.Fprintln(os.Stderr, "usage: scagent config check [path]")
		return 2
	}
	path := "/etc/scagent/config.yaml"
	if len(rest) == 2 {
		path = rest[1]
	}
	problems, err := app.ConfigCheck(path, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return app.ExitConfig
	}
	if len(problems) == 0 {
		fmt.Printf("%s: ok\n", path)
		return 0
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, p)
	}
	return app.ExitConfig
}
