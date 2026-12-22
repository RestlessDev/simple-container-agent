// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"testing"
)

func TestEventTypes_MatchGuide(t *testing.T) {
	guide := []string{
		"deployment.created", "deployment.state_changed", "deployment.deleted",
		"deployment.ports_changed", "operation.finished",
		"service.started", "service.died", "service.oom", "service.unhealthy", "service.crashloop",
		"quota.exceeded", "host.disk_low", "backup.completed", "backup.failed",
		"config.applied", "agent.upgraded",
		"host.restart_needed", "host.restart_scheduled", "host.restarting", "host.restarted",
	}
	have := map[string]bool{
		EventDeploymentCreated: true, EventDeploymentStateChanged: true, EventDeploymentDeleted: true,
		EventDeploymentPortsChanged: true, EventOperationFinished: true,
		EventServiceStarted: true, EventServiceDied: true, EventServiceOOM: true,
		EventServiceUnhealthy: true, EventServiceCrashloop: true,
		EventQuotaExceeded: true, EventHostDiskLow: true,
		EventBackupCompleted: true, EventBackupFailed: true,
		EventConfigApplied: true, EventAgentUpgraded: true,
		EventHostRestartNeeded: true, EventHostRestartScheduled: true,
		EventHostRestarting: true, EventHostRestarted: true,
	}
	for _, g := range guide {
		if !have[g] {
			t.Errorf("guide event type %q has no constant", g)
		}
	}
	if EventOverflow != "overflow" {
		t.Errorf("EventOverflow = %q", EventOverflow)
	}
	if EventEventsDropped != "events_dropped" {
		t.Errorf("EventEventsDropped = %q", EventEventsDropped)
	}
}

func TestEvent_JSONShape(t *testing.T) {
	ev := Event{
		Seq:          10412,
		Type:         EventServiceDied,
		Time:         mustParseTime(t, "2026-09-20T15:04:41Z"),
		DeploymentID: "app-7f3a9c",
		Service:      "web",
		Data:         json.RawMessage(`{"exit_code":137,"oom_killed":true}`),
	}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []string{"seq", "type", "time", "deployment_id", "service", "data"}
	if len(m) != len(want) {
		t.Fatalf("keys = %v, want exactly %v", m, want)
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, b)
		}
	}
}
