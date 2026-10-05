// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// Exit codes (task 41): 0 ok, 1 API error, 2 usage, 3 network.
const (
	exitOK      = 0
	exitAPI     = 1
	exitUsage   = 2
	exitNetwork = 3
)

// apiError prints an API error and returns exit 1.
func apiError(stderr io.Writer, cmd string, err error) int {
	var ae *client.APIError
	if errors.As(err, &ae) {
		fmt.Fprintf(stderr, "%s: %s (%d): %s\n", cmd, ae.Code, ae.StatusCode, ae.Message)
		return exitAPI
	}
	var nerr net.Error
	if errors.As(err, &nerr) {
		fmt.Fprintf(stderr, "%s: network: %v\n", cmd, err)
		return exitNetwork
	}
	fmt.Fprintf(stderr, "%s: %v\n", cmd, err)
	return exitAPI
}

// writeOperation prints an operation result as JSON and returns exit 0.
func writeOperation(stdout, stderr io.Writer, op *apitypes.Operation) int {
	if err := writeJSON(stdout, op); err != nil {
		fmt.Fprintf(stderr, "write: %v\n", err)
		return exitAPI
	}
	return exitOK
}

// exitCode maps a run error to the process exit code.
func exitCode(err error) int {
	if err == nil {
		return exitOK
	}
	var ae *client.APIError
	if errors.As(err, &ae) {
		return exitAPI
	}
	var nerr net.Error
	if errors.As(err, &nerr) {
		return exitNetwork
	}
	return exitAPI
}
