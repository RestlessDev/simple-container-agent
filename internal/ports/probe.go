// SPDX-License-Identifier: Apache-2.0

package ports

import (
	"net"
	"strconv"
)

// RealProbe checks the host: a port is free when it can be bound on
// 0.0.0.0. It uses plain net.Listen / net.ListenPacket (SO_REUSEADDR
// off) and closes what it opened immediately, so a port with TIME_WAIT
// residue is reported busy rather than silently handed out.
type RealProbe struct{}

// Free reports whether proto/port can be bound on 0.0.0.0 right now.
func (RealProbe) Free(proto string, port int) bool {
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	switch proto {
	case "tcp":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		_ = ln.Close()
		return true
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		_ = pc.Close()
		return true
	}
	return false
}
