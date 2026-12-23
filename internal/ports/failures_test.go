// SPDX-License-Identifier: Apache-2.0

package ports

import (
	"context"
	"net"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

func TestRealProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	var probe RealProbe
	tcp, udp := ln.Addr().(*net.TCPAddr).Port, pc.LocalAddr().(*net.UDPAddr).Port
	if probe.Free("tcp", tcp) || probe.Free("udp", udp) {
		t.Error("a port in use is reported free")
	}
	_, _ = ln.Close(), pc.Close()
	if !probe.Free("tcp", tcp) || !probe.Free("udp", udp) {
		t.Error("a closed port is reported in use")
	}
	if probe.Free("sctp", tcp) {
		t.Error("an unknown protocol is reported free")
	}
}

func TestAllocator_Failures(t *testing.T) {
	a := newTestAllocator(t, Range{Lo: 20000, Hi: 20010}, nil, nil, 1)
	ctx := context.Background()
	if _, err := a.Allocate(ctx, "app", []Request{{Service: "web", ContainerPort: 80, Protocol: "sctp"}}); err == nil {
		t.Error("an unknown protocol: no error")
	}
	req := []Request{{Service: "web", ContainerPort: 80, Protocol: "tcp"}}
	if _, err := a.Allocate(ctx, "missing", req); err == nil {
		t.Error("a missing deployment: no error")
	}
	st := testutil.TempStore(t)
	a.store = st
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allocate(ctx, "app", req); err == nil {
		t.Error("Allocate with a closed database: no error")
	}
	if _, err := a.ForDeployment(ctx, "app"); err == nil {
		t.Error("ForDeployment with a closed database: no error")
	}
}
