// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"time"
)

// Event is one lifecycle event (guide §15.3).
type Event struct {
	Seq          int64           `json:"seq"`
	Type         string          `json:"type"`
	Time         time.Time       `json:"time"`
	DeploymentID string          `json:"deployment_id"`
	Service      string          `json:"service"`
	Data         json.RawMessage `json:"data"`
}

// EventBatch is one webhook POST body (guide §15.3).
type EventBatch struct {
	AgentID string  `json:"agent_id"`
	Events  []Event `json:"events"`
}

// LogLine is one NDJSON log line (guide §15.1).
type LogLine struct {
	TS      time.Time `json:"ts"`
	Service string    `json:"service"`
	Stream  string    `json:"stream"`
	Line    string    `json:"line"`
}

// Event types (guide §15.3), spelled exactly.
const (
	EventDeploymentCreated      = "deployment.created"
	EventDeploymentStateChanged = "deployment.state_changed"
	EventDeploymentDeleted      = "deployment.deleted"
	EventDeploymentPortsChanged = "deployment.ports_changed"
	EventOperationFinished      = "operation.finished"
	EventServiceStarted         = "service.started"
	EventServiceDied            = "service.died"
	EventServiceOOM             = "service.oom"
	EventServiceUnhealthy       = "service.unhealthy"
	EventServiceCrashloop       = "service.crashloop"
	EventQuotaExceeded          = "quota.exceeded"
	EventHostDiskLow            = "host.disk_low"
	EventBackupCompleted        = "backup.completed"
	EventBackupFailed           = "backup.failed"
	EventConfigApplied          = "config.applied"
	EventAgentUpgraded          = "agent.upgraded"
	// The host's planned restart (guide §18.6).
	EventHostRestartNeeded    = "host.restart_needed"
	EventHostRestartScheduled = "host.restart_scheduled"
	EventHostRestarting       = "host.restarting"
	EventHostRestarted        = "host.restarted"
	// EventOverflow is emitted when a follow stream was dropped for being
	// too slow; EventEventsDropped when the ring replaced old events.
	EventOverflow      = "overflow"
	EventEventsDropped = "events_dropped"
)
