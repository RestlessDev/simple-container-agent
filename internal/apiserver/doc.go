// SPDX-License-Identifier: Apache-2.0

// Package apiserver is the agent's HTTPS API server: TLS 1.3 with pinned
// client keys (no PKI, guide §7.1), a router with per-route options, the
// 503 not_ready gate (guide §9.6), uniform JSON errors (guide §9.4), and
// graceful shutdown. Signature verification is task 10; this package is
// the transport and plumbing.
package apiserver
