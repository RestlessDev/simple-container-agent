// SPDX-License-Identifier: Apache-2.0

// Package atrest encrypts secrets before they are stored in SQLite, using
// a local 32-byte data key (guide §8.4). The format is XChaCha20-Poly1305:
// blob = 0x01 | nonce(24) | ciphertext+tag(16). The data key lives in
// /var/lib/scagent/keys/data.key (mode 0600) and is created atomically,
// never overwritten.
package atrest
