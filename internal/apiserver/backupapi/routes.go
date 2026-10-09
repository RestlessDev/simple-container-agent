// SPDX-License-Identifier: Apache-2.0

// Package backupapi exposes the backup endpoints of API guide §16 on the
// API server (task 44). Handlers depend on narrow interfaces (Deps) so
// tests use fakes; the production wiring is assembled by task 38/46.
package backupapi

import (
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
)

// Register wires the backup endpoints onto the server (guide §16) and
// returns the handlers: the app passes them to the deployments package
// as its RestoreHandler (task 45 production wiring).
// Patterns go through Server.Handle so Routes() lists them all.
func Register(s *apiserver.Server, d Deps) *handlers {
	h := &handlers{d: d}
	s.HandleFunc("POST /v1/deployments/{id}/backups", h.create,
		apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("POST /v1/deployments/{id}/backups/verify", h.verify,
		apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("GET /v1/deployments/{id}/backups", h.list)
	s.HandleFunc("GET /v1/backups", h.discover)
	s.HandleFunc("DELETE /v1/deployments/{id}/backups/{backup_id}", h.delete,
		apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("DELETE /v1/backups/{backup_id}", h.deleteByQuery,
		apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("PUT /v1/agent/backup-targets", h.putTargets,
		apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("GET /v1/agent/backup-targets", h.listTargets)
	return h
}
