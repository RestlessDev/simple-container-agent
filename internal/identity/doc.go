// SPDX-License-Identifier: Apache-2.0

// Package identity generates and persists everything that makes an agent
// this agent: the Ed25519 signing key, the X25519 encryption key, the
// WireGuard key, the TLS key and self-signed certificate, and the host
// binding used for clone detection (guide §5.5). Four independent private
// keys, never reused across purposes, all under <data_dir>/identity/.
package identity
