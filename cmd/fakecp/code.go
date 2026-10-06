// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// codeCmd implements `fakecp code --data-dir DIR [--ttl 1h]`: issue a
// setup code and print it. The code is persisted so `serve` can consume
// it.
func codeCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data-dir", "./fakecp-data", "data directory")
	ttl := fs.Duration("ttl", time.Hour, "code TTL")
	url := fs.String("url", "", "agent-facing CP base URL embedded in the code (u)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	codes, err := newFileSetupCodes(filepath.Join(*dataDir, "codes.json"), time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "code: %v\n", err)
		return 1
	}
	code, exp, err := codes.Issue(context.Background(), cpkit.IssueOptions{TTL: *ttl, BaseURL: *url})
	if err != nil {
		fmt.Fprintf(stderr, "code: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "code: %s\n", code)
	fmt.Fprintf(stdout, "expires: %s\n", exp.Format(time.RFC3339))
	return 0
}
