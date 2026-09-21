// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// ListenWithRetry listens on addr, retrying with backoff (1s, 2s, 4s ...
// capped at 10s) while the address is not yet available (EADDRNOTAVAIL,
// e.g. the tunnel IP does not exist until wg-sca is up). Any other error
// returns immediately; after maxWait the last error is returned.
func ListenWithRetry(ctx context.Context, addr string, clk sys.Clock, maxWait time.Duration) (net.Listener, error) {
	return listenWithRetry(ctx, addr, clk, maxWait, net.Listen)
}

// listenWithRetry is ListenWithRetry with an injectable listen function
// for tests.
func listenWithRetry(ctx context.Context, addr string, clk sys.Clock, maxWait time.Duration, listen func(network, address string) (net.Listener, error)) (net.Listener, error) {
	deadline := clk.Now().Add(maxWait)
	backoff := time.Second
	for {
		ln, err := listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) {
			return nil, err
		}
		if !clk.Now().Before(deadline) {
			return nil, fmt.Errorf("apiserver: address %s not available after %s: %w", addr, maxWait, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-clk.After(backoff):
		}
		backoff *= 2
		if backoff > 10*time.Second {
			backoff = 10 * time.Second
		}
	}
}
