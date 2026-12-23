// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// guide §15.3: managed container start/die/unhealthy become
// service.started / service.died / service.unhealthy with the service
// in the event's own field.
func TestEmitServiceEvent_MapsPodmanEvents(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	labels := map[string]string{engineManagedLabel: "true", engineDeploymentLabel: "app-1", engineServiceLabel: "web"}
	now := time.Date(2026, 9, 21, 0, 0, 1, 0, time.UTC)
	for _, ev := range []podman.Event{
		{Type: "container", Action: "start", ID: "c1", Labels: labels, Time: now},
		{Type: "container", Action: "died", ID: "c1", Labels: labels, Time: now, ExitCode: 137},
		{Type: "container", Action: "health_status", ID: "c1", Labels: labels, Time: now, Health: "healthy"},
		{Type: "container", Action: "health_status", ID: "c1", Labels: labels, Time: now, Health: "unhealthy"},
		{Type: "container", Action: "create", ID: "c1", Labels: labels, Time: now},
		{Type: "container", Action: "start", ID: "c2", Labels: map[string]string{engineManagedLabel: "true"}, Time: now},
	} {
		env.r.emitServiceEvent(ctx, ev)
	}
	evs, err := env.st.EventsSince(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range evs {
		types = append(types, e.Type)
		if e.DeploymentID != "app-1" || e.Service != "web" {
			t.Fatalf("event %s: deployment %q service %q", e.Type, e.DeploymentID, e.Service)
		}
		if e.Type == apitypes.EventServiceDied {
			var d map[string]any
			_ = json.Unmarshal(e.DataJSON, &d)
			if d["exit_code"] != float64(137) {
				t.Fatalf("died data = %v", d)
			}
			if _, ok := d["oom_killed"]; !ok {
				t.Fatalf("died data lacks oom_killed: %v", d)
			}
		}
	}
	want := []string{apitypes.EventServiceStarted, apitypes.EventServiceDied, apitypes.EventServiceUnhealthy}
	if len(types) != len(want) {
		t.Fatalf("events = %v, want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("events = %v, want %v", types, want)
		}
	}
}

// A container that died because the kernel killed it for memory reports
// service.died and then service.oom. Podman's own flag is one source; the
// kernel log is the other, because Podman 4.9 on Ubuntu 24.04 leaves the
// flag false and a container it restarted already has a fresh one.
func TestEmitServiceEvent_OOM(t *testing.T) {
	labels := map[string]string{engineManagedLabel: "true", engineDeploymentLabel: "app-1", engineServiceLabel: "web"}
	ts := time.Date(2026, 9, 21, 0, 0, 1, 0, time.UTC)
	for _, tc := range []struct {
		name           string
		podman, kernel bool
		noKernelLog    bool
		want           []string
	}{
		{name: "podman flag", podman: true, want: []string{apitypes.EventServiceDied, apitypes.EventServiceOOM}},
		{name: "kernel log", kernel: true, want: []string{apitypes.EventServiceDied, apitypes.EventServiceOOM}},
		{name: "both", podman: true, kernel: true, want: []string{apitypes.EventServiceDied, apitypes.EventServiceOOM}},
		{name: "podman flag, no kernel log", podman: true, noKernelLog: true, want: []string{apitypes.EventServiceDied, apitypes.EventServiceOOM}},
		{name: "ordinary exit", want: []string{apitypes.EventServiceDied}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			ctx := context.Background()
			if _, err := env.fake.PullImage(ctx, "busybox", nil); err != nil {
				t.Fatal(err)
			}
			id, err := env.fake.CreateContainer(ctx, podman.ContainerSpec{Name: "c1", Image: "busybox", Labels: labels})
			if err != nil {
				t.Fatal(err)
			}
			env.fake.SetOOMKilled(id, tc.podman)
			if !tc.noKernelLog {
				env.r.deps.OOMKilled = func(got string) bool { return tc.kernel && got == id }
			}
			env.r.emitServiceEvent(ctx, podman.Event{Type: "container", Action: "died", ID: id, Labels: labels, Time: ts, ExitCode: 137})
			evs, err := env.st.EventsSince(ctx, 0, 100)
			if err != nil {
				t.Fatal(err)
			}
			var types []string
			for _, e := range evs {
				types = append(types, e.Type)
				var d map[string]any
				if err := json.Unmarshal(e.DataJSON, &d); err != nil {
					t.Fatal(err)
				}
				if d["container_id"] != id || e.DeploymentID != "app-1" || e.Service != "web" || !e.TS.Equal(ts) {
					t.Fatalf("event %+v, data %v", e, d)
				}
				if oom := len(tc.want) == 2; e.Type == apitypes.EventServiceDied && d["oom_killed"] != oom {
					t.Fatalf("oom_killed = %v, want %v", d["oom_killed"], oom)
				}
			}
			if !slices.Equal(types, tc.want) {
				t.Fatalf("events = %v, want %v", types, tc.want)
			}
		})
	}
}
