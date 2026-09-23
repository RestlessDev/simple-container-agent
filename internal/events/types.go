// SPDX-License-Identifier: Apache-2.0

// Package events is the agent's event bus (guide §15.3, task 34):
// publishers call Publish, the bus persists every event (seq survives
// restarts) and fans it out to subscribers. Subscribers get the
// persisted backlog first, then live events, with no gap and no
// duplicate. A subscriber that cannot keep up is dropped with a final
// overflow event instead of blocking the publisher.
package events

import (
	"encoding/json"
	"time"
)

// Event is one bus payload. Seq is assigned by the bus on Publish.
type Event struct {
	Type         string
	Time         time.Time
	DeploymentID string
	Service      string
	Data         json.RawMessage
}

// Nop is a no-op publisher for tests that do not care about events.
type Nop struct{}

// Publish does nothing.
func (Nop) Publish(Event) {}
