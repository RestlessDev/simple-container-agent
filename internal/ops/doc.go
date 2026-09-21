// SPDX-License-Identifier: Apache-2.0

// Package ops is the operation store wrapper shared by the API server and
// the engine: it turns the state store's operations table into the
// apitypes.Operation lifecycle (guide §9.3) — pending → running →
// succeeded|failed, with named steps, kind-specific results, canonical
// error codes, and a Wait helper for ?wait=true.
package ops
