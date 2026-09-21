// SPDX-License-Identifier: Apache-2.0

// Package podman is the agent's own view of container operations: the
// types and Client interface every engine, reconciler, and compose
// translation task depends on, plus an in-memory fake that behaves like
// Podman where it matters (unique names, refusing to remove a network
// that still has containers, refusing duplicate names) so engine
// ordering bugs show up in unit tests.
//
// The types here are deliberately NOT libpod JSON — the mapping to the
// real libpod REST API lives in tasks 13-15. The package must not read
// the environment and must not import the real client.
package podman
