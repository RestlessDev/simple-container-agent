// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// WriteJSON writes v as a JSON response with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes the guide §9.4 error body for err. API errors pass
// through; anything else becomes a generic internal/500 whose message
// never leaks the original text. The cause is logged at Error level with
// the request id, never sent to the client.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	ae := apierr.From(err)
	if r != nil {
		if logger := LoggerFrom(r.Context()); logger != nil {
			logger.Error("request failed",
				"request_id", RequestID(r.Context()),
				"code", ae.Code,
				"cause", ae.Unwrap(),
			)
		}
	}
	WriteJSON(w, ae.Status, ae.Body())
}

// DecodeJSON decodes the request body into v, strictly (unknown fields
// rejected, 1 MiB limit). On failure it writes the error response and
// returns false.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body := http.MaxBytesReader(w, r.Body, apitypes.MaxBodyBytes)
	if err := apitypes.Decode(body, v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			WriteError(w, r, apierr.NewCode(apierr.PayloadTooLarge, "body too large"))
		} else {
			WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		}
		return false
	}
	return true
}
