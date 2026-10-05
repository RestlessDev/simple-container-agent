// SPDX-License-Identifier: Apache-2.0

// Package apitypes defines, in exactly one place, every JSON structure that
// crosses a process boundary, mirroring the API guide in the
// simple-container-agent-docs repo (docs/spec/api-documentation.md, the
// API guide) one-to-one: the agent's /v1 API, registration/heartbeat/fleet
// config, events, sealed values, setup codes and backup manifests. The
// agent, the SDK, scactl, pkg/cpkit and the fake CP all import this
// package, so the wire contract cannot drift.
//
// Requests are decoded strictly (Decode); responses leniently (plain
// json.Unmarshal, ignoring unknown fields). Field names are snake_case,
// timestamps RFC 3339 UTC, sizes bytes, CPU millicores, durations in
// seconds with an _s suffix.
package apitypes
