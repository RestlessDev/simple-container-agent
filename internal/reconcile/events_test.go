// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"context"
	"encoding/json"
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
