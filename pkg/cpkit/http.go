// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"encoding/json"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
)

// writeError writes an API error envelope (guide §9.4).
func writeError(w http.ResponseWriter, e *apierr.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(e.Body())
}

// writeJSON writes a JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
