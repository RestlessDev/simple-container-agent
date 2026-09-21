// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// fakeListener is a net.Listener that only exists to be returned.
type fakeListener struct{ addr net.Addr }

func (f *fakeListener) Accept() (net.Conn, error) { return nil, errors.New("not used") }
func (f *fakeListener) Close() error              { return nil }
func (f *fakeListener) Addr() net.Addr            { return f.addr }

func TestListenWithRetry_WaitsForAddress(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	attempts := 0
	listen := func(network, address string) (net.Listener, error) {
		attempts++
		if attempts <= 2 {
			return nil, syscall.EADDRNOTAVAIL
		}
		return &fakeListener{addr: &net.TCPAddr{IP: net.ParseIP("10.77.0.7"), Port: 8443}}, nil
	}
	ctx := context.Background()
	done := make(chan struct{})
	var ln net.Listener
	var err error
	go func() {
		ln, err = listenWithRetry(ctx, "10.77.0.7:8443", clk, 10*time.Second, listen)
		close(done)
	}()

	// Attempt 1 fails; the retry registers a 1s timer.
	clk.BlockUntil(1)
	clk.Advance(1 * time.Second)
	// Attempt 2 fails; the retry registers a 2s timer.
	clk.BlockUntil(2)
	clk.Advance(2 * time.Second)
	// Attempt 3 succeeds.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("listenWithRetry did not return")
	}
	if err != nil {
		t.Fatalf("listenWithRetry: %v", err)
	}
	if ln == nil {
		t.Fatalf("no listener")
	}
	if attempts != 3 {
		t.Fatalf("attempts: got %d, want 3", attempts)
	}
}

func TestListenWithRetry_GivesUpAfterMaxWait(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	listen := func(network, address string) (net.Listener, error) {
		return nil, syscall.EADDRNOTAVAIL
	}
	ctx := context.Background()
	done := make(chan struct{})
	var err error
	go func() {
		_, err = listenWithRetry(ctx, "10.77.0.7:8443", clk, 3*time.Second, listen)
		close(done)
	}()

	clk.BlockUntil(1)
	clk.Advance(1 * time.Second) // attempt 2 fails
	clk.BlockUntil(2)
	clk.Advance(2 * time.Second) // attempt 3 fails, now >= deadline
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("listenWithRetry did not give up")
	}
	if err == nil {
		t.Fatalf("expected an error after maxWait")
	}
}

func TestListenWithRetry_NonEADDRReturnsImmediately(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	want := errors.New("address already in use")
	listen := func(network, address string) (net.Listener, error) {
		return nil, want
	}
	_, err := listenWithRetry(context.Background(), "127.0.0.1:8443", clk, 10*time.Second, listen)
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func TestListenWithRetry_CancelledContext(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	listen := func(network, address string) (net.Listener, error) {
		return nil, syscall.EADDRNOTAVAIL
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var err error
	go func() {
		_, err = listenWithRetry(ctx, "10.77.0.7:8443", clk, 10*time.Second, listen)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("listenWithRetry did not honour cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}
