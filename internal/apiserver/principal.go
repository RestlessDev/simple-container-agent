// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"crypto/ed25519"
	"log/slog"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
)

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeyLogger
	ctxKeyPrincipal
	ctxKeyBody
)

// WithRequestID returns a context carrying the request id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKeyRequestID, id)
}

// RequestID returns the request id stored in ctx, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(ctxKeyRequestID).(string)
	return id
}

// WithLogger returns a context carrying the server logger.
func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, ctxKeyLogger, l)
}

// LoggerFrom returns the logger stored in ctx, or nil.
func LoggerFrom(ctx context.Context) *slog.Logger {
	l, _ := ctx.Value(ctxKeyLogger).(*slog.Logger)
	return l
}

// Principal is the authenticated caller: the pinned key that signed the
// request and its role.
type Principal struct {
	KeyID string
	Role  sign.Role
}

// WithPrincipal returns a context carrying the authenticated principal.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKeyPrincipal, p)
}

// PrincipalFrom returns the authenticated principal stored in ctx.
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKeyPrincipal).(Principal)
	return p, ok
}

// withBody returns a context carrying the exact request body bytes read by
// the signature middleware (the signature covers them, so they are the
// authoritative copy; the idempotency middleware hashes them instead of
// re-reading the body).
func withBody(ctx context.Context, body []byte) context.Context {
	return context.WithValue(ctx, ctxKeyBody, body)
}

// bodyFrom returns the request body bytes stored by the signature
// middleware, or nil.
func bodyFrom(ctx context.Context) []byte {
	b, _ := ctx.Value(ctxKeyBody).([]byte)
	return b
}

// ClientPubKey returns the Ed25519 public key from the client certificate
// in r.TLS, or nil if there is none or it is not Ed25519.
func ClientPubKey(r *http.Request) ed25519.PublicKey {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	pub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil
	}
	return pub
}
