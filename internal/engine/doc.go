// SPDX-License-Identifier: Apache-2.0

// Package engine runs the deployment pipeline (guide §11.1): validate →
// admit → persist → resolve_images → secrets → networks → volumes →
// quota → containers → firewall → start → hooks → finalize, as a
// resumable, step-recorded operation. Any failure rolls back everything
// the attempt created (delete by label, never by memory). The desired
// state row is written before any side effect, so the reconciler (task
// 31) can finish or clean up after a crash. Operations run on the
// engine's own context, never the HTTP request context.
package engine
