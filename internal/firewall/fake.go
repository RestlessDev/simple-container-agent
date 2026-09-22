// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"sync"
)

// FakeGroupSource is a scriptable GroupSource for tests.
type FakeGroupSource struct {
	mu    sync.Mutex
	fn    FleetNetwork
	err   error
	calls int
}

// NewFakeGroupSource returns a FakeGroupSource with the given network.
func NewFakeGroupSource(fn FleetNetwork) *FakeGroupSource {
	return &FakeGroupSource{fn: fn}
}

// Groups implements GroupSource.
func (f *FakeGroupSource) Groups(context.Context) (FleetNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.fn, f.err
}

// SetError makes Groups fail.
func (f *FakeGroupSource) SetError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// Calls returns the number of Groups invocations.
func (f *FakeGroupSource) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}
