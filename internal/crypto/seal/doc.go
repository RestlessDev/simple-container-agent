// SPDX-License-Identifier: Apache-2.0

// Package seal implements the sealed-secret envelope of the API guide §8:
// HPKE (RFC 9180) base mode with DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256 and ChaCha20-Poly1305, info "scagent-sealed-v1". Anyone with
// the agent's public key can seal a secret; only the agent can open it.
// The wire form is apitypes.SealedValue{V:1, Enc, CT} with base64url
// (no padding) fields.
//
// The HPKE library is github.com/cloudflare/circl/hpke (ADR-0002); the
// RFC 9180 Appendix A.2 vector test proves the primitive is standard.
package seal
