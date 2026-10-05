// SPDX-License-Identifier: Apache-2.0

// Package deployments exposes the deployment CRUD, hostname and
// validation endpoints of API guide §11 on the API server (task 25).
// Handlers depend on narrow interfaces (Deps) so tests use fakes and
// never real Podman; the production wiring is assembled by task 38.
package deployments

import (
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
)

// Register wires the deployment endpoints onto the server. Every
// pattern goes through Server.Handle so Routes() lists them all
// (consumed by tasks 39 and 47).
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("POST /v1/deployments", h.create)
	s.HandleFunc("POST /v1/compose/validate", h.composeValidate)
	s.HandleFunc("GET /v1/deployments", h.list)
	s.HandleFunc("GET /v1/deployments/{id}", h.get)
	s.HandleFunc("PUT /v1/deployments/{id}", h.put)
	s.HandleFunc("PATCH /v1/deployments/{id}", h.patch)
	s.HandleFunc("PUT /v1/deployments/{id}/hostnames", h.putHostnames)
	s.HandleFunc("POST /v1/deployments/{id}/redeploy", h.redeploy)
	s.HandleFunc("GET /v1/hostnames", h.hostnamesList)
	s.HandleFunc("GET /v1/hostnames/{name}", h.hostnamesGet)
	RegisterLifecycle(s, d)
}
