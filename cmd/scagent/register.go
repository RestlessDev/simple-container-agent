// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/RestlessDev/simple-container-agent/code/internal/register"
	"github.com/RestlessDev/simple-container-agent/code/internal/secret"
)

// registerCmd implements `scagent register` (guide §5.1-§5.2): resolve
// the setup code (flags > SCA_SETUP_CODE > /etc/scagent/setup-code),
// run the registration flow, and exit 0 on success.
func registerCmd(args []string) int {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	cpURL := fs.String("cp-url", "", "control-plane base URL (https)")
	token := fs.String("token", "", "one-time bootstrap token")
	pin := fs.String("cp-pin", "", "control-plane TLS SPKI pin (sha256:<hex>)")
	setupCode := fs.String("setup-code", "", "setup code (sca1....)")
	allowInsecure := fs.Bool("allow-insecure-cp", false, "accept http:// CP (development only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	in, err := register.ResolveInput(register.Flags{
		CPURL:           *cpURL,
		Token:           secret.String(*token),
		Pin:             *pin,
		SetupCode:       *setupCode,
		AllowInsecureCP: *allowInsecure,
	}, os.Getenv, register.OSFS{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "register:", err)
		return 1
	}
	if in.DevMode {
		fmt.Fprintln(os.Stderr, "register: WARNING: --allow-insecure-cp is set; the CP connection is NOT encrypted")
	}
	// The full flow (identity keys, facts, tunnel bring-up) is wired by
	// task 38; this subcommand validates the input and reports the
	// resolved CP.
	fmt.Printf("register: resolved CP %s (pin %s)\n", in.CPURL, in.Pin)
	_ = context.Background()
	return 0
}
