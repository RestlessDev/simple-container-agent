// SPDX-License-Identifier: Apache-2.0

//go:build integration

package ports

import (
	"io"
	"net"
	"strconv"
	"testing"
)

// TestProbe_RealBind exercises the real probe against the host: a bound
// port is not free, releasing it makes it free again, for both TCP and
// UDP.
func TestProbe_RealBind(t *testing.T) {
	p := RealProbe{}
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			port := freePort(t, proto)
			if !p.Free(proto, port) {
				t.Fatalf("Free(%s, %d) = false, want true (port should be free)", proto, port)
			}
			blocker := bindPort(t, proto, port)
			if p.Free(proto, port) {
				t.Fatalf("Free(%s, %d) = true while bound, want false", proto, port)
			}
			if err := blocker.Close(); err != nil {
				t.Fatalf("close blocker: %v", err)
			}
			if !p.Free(proto, port) {
				t.Fatalf("Free(%s, %d) = false after release, want true", proto, port)
			}
		})
	}
}

// freePort asks the OS for a currently free port of the given protocol.
func freePort(t *testing.T, proto string) int {
	t.Helper()
	switch proto {
	case "tcp":
		ln, err := net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("freePort tcp: %v", err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	case "udp":
		pc, err := net.ListenPacket("udp", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("freePort udp: %v", err)
		}
		defer pc.Close()
		return pc.LocalAddr().(*net.UDPAddr).Port
	}
	t.Fatalf("freePort: unknown protocol %q", proto)
	return 0
}

// bindPort binds proto/port on 0.0.0.0 and returns the closer.
func bindPort(t *testing.T, proto string, port int) io.Closer {
	t.Helper()
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	switch proto {
	case "tcp":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("bind tcp %d: %v", port, err)
		}
		return ln
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatalf("bind udp %d: %v", port, err)
		}
		return pc
	}
	t.Fatalf("bindPort: unknown protocol %q", proto)
	return nil
}
