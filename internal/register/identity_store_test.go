// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

func storeWithIdentity(t *testing.T, machineID, instanceID string) *IdentityStore {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	if err := st.SetIdentity(context.Background(), state.Identity{
		AgentID: "agt_01HZXK3M9P", CPURL: "https://cp.example.com",
		CPKeys:   []state.CPKey{{ID: "cp1", Ed25519: "AAAA", Role: "admin"}},
		TunnelIP: "10.8.0.2", OverlayCIDR: "10.8.0.0/16", TunnelMode: "wireguard",
		MachineID: machineID, CloudInstanceID: instanceID, RegisteredAt: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	return NewIdentityStore(st)
}

func TestCheckHost_SameIDsOK(t *testing.T) {
	s := storeWithIdentity(t, "m1", "i1")
	if err := s.CheckHost(context.Background(), fakeHostIDs{machine: "m1", instance: "i1"}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestCheckHost_MachineIDChangedRefusesStart(t *testing.T) {
	s := storeWithIdentity(t, "m1", "i1")
	if err := s.CheckHost(context.Background(), fakeHostIDs{machine: "m2", instance: "i1"}); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("err = %v, want ErrIdentityMismatch", err)
	}
}

func TestCheckHost_CloudInstanceIDChangedRefusesStart(t *testing.T) {
	s := storeWithIdentity(t, "m1", "i1")
	if err := s.CheckHost(context.Background(), fakeHostIDs{machine: "m1", instance: "i2"}); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("err = %v, want ErrIdentityMismatch", err)
	}
}

func TestCheckHost_NoCloudInstanceIDRecordedAndNoneNowOK(t *testing.T) {
	s := storeWithIdentity(t, "m1", "")
	if err := s.CheckHost(context.Background(), fakeHostIDs{machine: "m1"}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestCheckHost_CloudInstanceAppearsAfterRegistrationRefuses(t *testing.T) {
	s := storeWithIdentity(t, "m1", "")
	if err := s.CheckHost(context.Background(), fakeHostIDs{machine: "m1", instance: "i1"}); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("err = %v, want ErrIdentityMismatch (cloned onto a provider)", err)
	}
}

func TestCheckHost_NotRegisteredOK(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	s := NewIdentityStore(st)
	if err := s.CheckHost(context.Background(), fakeHostIDs{machine: "m1"}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}
