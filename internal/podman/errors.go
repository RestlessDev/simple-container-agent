// SPDX-License-Identifier: Apache-2.0

package podman

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrNotFound is returned (via errors.Is) when a resource does not exist.
var ErrNotFound = errors.New("podman: not found")

// ErrConflict is returned (via errors.Is) when an operation conflicts
// with the current state: duplicate names, removing a network that still
// has containers, removing a running container without force.
var ErrConflict = errors.New("podman: conflict")

// ErrNotRunning is returned (via errors.Is) when an operation requires a
// running container but the container is not running (e.g. Stats on a
// stopped container).
var ErrNotRunning = errors.New("podman: not running")

// APIError wraps other failures (HTTP status + message). errors.Is works
// for 404 -> ErrNotFound and 409 -> ErrConflict.
type APIError struct {
	Status  int
	Message string
}

// Error implements error.
func (e *APIError) Error() string {
	return fmt.Sprintf("podman: %s (status %d)", e.Message, e.Status)
}

// Is maps HTTP status codes onto the package sentinel errors so callers
// can use errors.Is(err, ErrNotFound) / errors.Is(err, ErrConflict)
// against both the fake and the real client.
func (e *APIError) Is(target error) bool {
	switch e.Status {
	case http.StatusNotFound:
		return target == ErrNotFound
	case http.StatusConflict:
		return target == ErrConflict
	case http.StatusInternalServerError:
		// libpod surfaces several conflicts as HTTP 500 with a message
		// ("secret name in use", "volume is being used", "network is
		// being used", ...); treat those as conflicts for parity with
		// the fake client.
		if target == ErrConflict {
			m := strings.ToLower(e.Message)
			if strings.Contains(m, "in use") || strings.Contains(m, "being used") || strings.Contains(m, "already exists") {
				return true
			}
		}
	}
	return false
}
