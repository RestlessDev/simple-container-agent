// SPDX-License-Identifier: Apache-2.0

package client

import (
	"testing"
)

// TestContract_RouteTableCoversServerRoutes verifies that every route the
// real apiserver registers has a corresponding entry in RouteTable. This
// is the contract test: when a new endpoint is added to the server, this
// test fails until the client covers it.
func TestContract_RouteTableCoversServerRoutes(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	serverRoutes := ts.api.Routes()
	for _, route := range serverRoutes {
		if _, ok := RouteTable[route]; !ok {
			t.Errorf("server route %s has no client method in RouteTable", route)
		}
	}
}

// TestContract_EveryRouteTableEntryIsReal verifies every RouteTable entry
// names a method that exists on *Client (checked via reflection in
// TestRouteTable) and that the route pattern is well-formed.
func TestContract_EveryRouteTableEntryIsReal(t *testing.T) {
	for route := range RouteTable {
		if len(route) < 4 || route[0] < 'A' || route[0] > 'Z' {
			t.Errorf("route %q is not METHOD /v1/path", route)
		}
	}
}
