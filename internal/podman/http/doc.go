// SPDX-License-Identifier: Apache-2.0

// Package http implements podman.Client over Podman's libpod REST API on
// the unix socket (SPEC-AMENDMENTS A2). Task 13 covers transport,
// errors, images, and containers; networks/volumes/secrets (task 14) and
// logs/stats/exec/events (task 15) are stubs returning
// errors.New("not implemented").
//
// Endpoints (base http://d/<APIVersion>/libpod, host ignored — the
// transport dials the socket):
//
//	GET  /_ping                                  -> 200 "OK"
//	GET  /version                                -> {Version, ApiVersion, ...}
//	POST /images/pull?reference=<ref>&policy=always  (X-Registry-Auth, NDJSON stream)
//	GET  /images/<ref>/json                      -> {Id, RepoDigests, Size}
//	DELETE /images/<ref>?force=<bool>            -> 404 ErrNotFound, 409 ErrConflict
//	POST /images/prune?all=false                 -> [{Size}, ...]
//	POST /containers/create                      -> {Id, Warnings}
//	POST /containers/<id>/start                  -> 204; 304 = already started (success)
//	POST /containers/<id>/stop?timeout=<sec>     -> 204; 304 = already stopped (success)
//	POST /containers/<id>/restart?t=<sec>        -> 204
//	DELETE /containers/<id>?force=<bool>&v=false -> 204 (v=false: never remove anonymous volumes)
//	GET  /containers/<id>/json                   -> inspect (see containers.go mapping)
//	GET  /containers/json?all=true&filters=...   -> list
//
// Fixture note: the testdata fixtures were constructed from the
// documented libpod shapes in the task's endpoint reference, not
// recorded from a live Podman (no VM access at task-13 time). The
// integration test (integration_test.go, //go:build integration) against
// a real socket in the VM is the authority; if a field name is wrong
// there, fix the mapping, regenerate goldens with -update, and record
// the correction here.
//
// Task 14 notes:
//   - Networks use lower-case JSON keys; volumes use upper-case Name,
//     Label, Options, Mountpoint (a libpod inconsistency).
//   - The bridge interface name comes from network_interface; if absent
//     in a Podman version it is returned empty and task 28's firewall
//     model matches on subnet instead.
//   - Secrets use the file driver, which stores payloads unencrypted
//     (root-only) under the graph root. Accepted risk: the agent's own
//     copy is encrypted at rest (task 07) and the payload never appears
//     in logs or error messages.
package http
