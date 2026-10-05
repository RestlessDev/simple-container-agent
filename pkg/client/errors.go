// SPDX-License-Identifier: Apache-2.0

package client

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// APIError is a non-2xx response from the agent. Use errors.As to
// recover it from any client method.
type APIError struct {
	StatusCode int
	Code       string // one of apitypes.ErrorCodes
	Message    string
	Details    map[string]any
}

func (e *APIError) Error() string {
	return fmt.Sprintf("client: %s (%d): %s", e.Code, e.StatusCode, e.Message)
}

// Is reports whether err is an APIError with the given code.
func IsAPIError(err error, code string) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	return ae.Code == code
}

// decodeError parses a non-2xx response body into an *APIError. A body
// that is not the documented error shape is still returned as an
// *APIError with Code "internal" so callers always get a typed error.
func decodeError(resp *http.Response, body []byte) *APIError {
	var eb apitypes.ErrorBody
	if err := jsonUnmarshal(body, &eb); err != nil || eb.Error.Code == "" {
		return &APIError{
			StatusCode: resp.StatusCode,
			Code:       "internal",
			Message:    fmt.Sprintf("unexpected error response (HTTP %d)", resp.StatusCode),
		}
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Code:       eb.Error.Code,
		Message:    eb.Error.Message,
		Details:    eb.Error.Details,
	}
}
