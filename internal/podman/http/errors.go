// SPDX-License-Identifier: Apache-2.0

package http

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// mapError converts a non-2xx response into a podman.APIError. libpod
// error bodies look like {"cause":"...","message":"...","response":404};
// non-JSON bodies fall back to the status text or the raw body.
func mapError(status int, body []byte) error {
	var e struct {
		Cause    string `json:"cause"`
		Message  string `json:"message"`
		Response int    `json:"response"`
	}
	msg := ""
	if err := json.Unmarshal(body, &e); err == nil {
		msg = e.Message
		if msg == "" {
			msg = e.Cause
		}
	}
	if msg == "" {
		msg = strings.TrimSpace(string(body))
		if msg == "" {
			msg = http.StatusText(status)
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
	}
	return &podman.APIError{Status: status, Message: msg}
}
