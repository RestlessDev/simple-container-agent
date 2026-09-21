// SPDX-License-Identifier: Apache-2.0

// Package fsx provides small, safe filesystem helpers: atomic file writes
// via a same-directory temp file, fsync, rename, and directory fsync, so
// a crash never leaves a partially written file at the target path.
package fsx
