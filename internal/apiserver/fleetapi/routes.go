// SPDX-License-Identifier: Apache-2.0

// Package fleetapi exposes the fleet-config push endpoints of guide
// §10.3 (task 37): PUT /v1/agent/config and PUT /v1/agent/network.
// The bundle is verified and applied by the fleet Manager behind the
// local safety rails; the endpoints only map the result onto the wire
// errors (400 invalid_body, 409 stale_generation, 422 invalid_config).
package fleetapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/fleet"
)

// maxBundleBytes is the bundle size limit (guide §17.4 rail 7).
const maxBundleBytes = 1 << 20

// Deps is what the handlers need.
type Deps struct {
	Apply            func(ctx context.Context, raw []byte, source string) (int64, bool, error)
	ApplyNetworkOnly func(ctx context.Context, raw []byte) (int64, bool, error)
	Log              *slog.Logger
}

// Register wires the fleet-config endpoints onto the server.
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("PUT /v1/agent/config", h.config)
	s.HandleFunc("PUT /v1/agent/network", h.network)
}

type handlers struct {
	d Deps
}

// config handles PUT /v1/agent/config: apply a full signed bundle.
func (h *handlers) config(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r)
	if err != nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	if !json.Valid(raw) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	gen, changed, err := h.d.Apply(r.Context(), raw, "push")
	h.writeResult(w, r, gen, changed, err)
}

// network handles PUT /v1/agent/network: apply only proxy_groups,
// api_sources and generation (guide §10.3).
func (h *handlers) network(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r)
	if err != nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	if !json.Valid(raw) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	gen, changed, err := h.d.ApplyNetworkOnly(r.Context(), raw)
	h.writeResult(w, r, gen, changed, err)
}

// writeResult maps the Manager result onto the wire.
func (h *handlers) writeResult(w http.ResponseWriter, r *http.Request, gen int64, changed bool, err error) {
	if err == nil {
		apiserver.WriteJSON(w, http.StatusOK, map[string]any{
			"applied_generation": gen,
			"changed":            changed,
		})
		return
	}
	var ie *fleet.InvalidConfigError
	if errors.As(err, &ie) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidConfig, "invalid config").
			WithDetails("reason", ie.Reason))
		return
	}
	var se *fleet.StaleGenerationError
	if errors.As(err, &se) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.StaleGeneration, "stale generation").
			WithDetails("applied_generation", se.Applied))
		return
	}
	h.d.Log.Error("fleet: apply", "err", err)
	apiserver.WriteError(w, r, apierr.NewCode(apierr.Internal, "internal error"))
}

// readBody reads at most maxBundleBytes+1 bytes.
func readBody(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBundleBytes {
		return nil, errors.New("fleetapi: bundle too large")
	}
	return raw, nil
}
