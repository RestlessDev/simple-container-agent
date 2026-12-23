// SPDX-License-Identifier: Apache-2.0

// Package webhooks delivers agent events to the CP's webhook URL
// (guide §10.5, §15.3): signed batches, at-least-once, retries with
// backoff, bounded by the events store retention.
package webhooks

import (
	"encoding/json"
	"reflect"
	"strings"
)

// Config is the webhook registration: the CP URL and the event type
// filter. Events == ["*"] (or empty) means all types.
type Config struct {
	URL    string
	Events []string
}

// All reports whether the config subscribes to every event type.
func (c Config) All() bool {
	for _, e := range c.Events {
		if e == "*" {
			return true
		}
	}
	return len(c.Events) == 0
}

// Allows reports whether the event type passes the filter.
func (c Config) Allows(typ string) bool {
	if c.All() {
		return true
	}
	for _, e := range c.Events {
		if e == typ {
			return true
		}
	}
	return false
}

// eventDataFields lists the permitted data keys per event type
// (guide §15.3: payloads carry identifiers, names, states and exit
// codes only; never secrets, environment values or log text).
var eventDataFields = map[string][]string{
	"operation.finished": {"operation_id", "state"},
	"config.applied":     {"generation"},
	"service.started":    {"container_id"},
	"service.died":       {"container_id", "exit_code", "oom_killed"},
	"service.oom":        {"container_id"},
	"service.unhealthy":  {"container_id"},
	"events_dropped":     {"count"},
}

// dataFields documents the same allowlist with struct tags; the
// reflection test keeps it in sync with eventDataFields.
type dataFields struct {
	OperationID string `json:"operation_id" events:"operation.finished"`
	State       string `json:"state" events:"operation.finished"`
	Generation  int64  `json:"generation" events:"config.applied"`
	ContainerID string `json:"container_id" events:"service.started,service.died,service.oom,service.unhealthy"`
	ExitCode    int    `json:"exit_code" events:"service.died"`
	OOMKilled   bool   `json:"oom_killed" events:"service.died"`
	Count       int64  `json:"count" events:"events_dropped"`
}

// sanitizeData keeps only the permitted data keys for the event type;
// unknown types and unknown keys are dropped (data becomes {}).
func sanitizeData(typ string, data []byte) json.RawMessage {
	allowed := eventDataFields[typ]
	if len(allowed) == 0 {
		return json.RawMessage("{}")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return json.RawMessage("{}")
	}
	out := make(map[string]json.RawMessage, len(allowed))
	for _, k := range allowed {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

// allowlistFromTags rebuilds eventDataFields from the dataFields struct
// tags, so the two cannot drift apart.
func allowlistFromTags() map[string][]string {
	out := map[string][]string{}
	typ := reflect.TypeOf(dataFields{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		key := strings.Split(f.Tag.Get("json"), ",")[0]
		for _, evt := range strings.Split(f.Tag.Get("events"), ",") {
			out[evt] = append(out[evt], key)
		}
	}
	return out
}
