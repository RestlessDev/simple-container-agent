// SPDX-License-Identifier: Apache-2.0

// Package apierr defines the API error type and the canonical error codes
// from API guide §20 / API-CONTRACT.md. Handlers may only use these codes;
// adding one requires an API-guide change first.
package apierr

import (
	"errors"
	"fmt"
)

// Error is an API error with a stable code, an HTTP status, a message safe
// to send to clients, and optional details.
type Error struct {
	Code    string
	Status  int
	Message string
	Details map[string]any

	cause error
}

// New builds an Error with an explicit status. Tests only: production code
// must use NewCode so statuses come from the canonical table.
func New(code string, status int, msg string) *Error {
	return &Error{Code: code, Status: status, Message: msg}
}

// NewCode builds an Error whose status is looked up from the canonical
// table. It panics on an unknown code: that is a programmer error.
func NewCode(code Code, msg string) *Error {
	status, ok := StatusOf(code)
	if !ok {
		panic(fmt.Sprintf("apierr: unknown code %q", code))
	}
	return &Error{Code: code, Status: status, Message: msg}
}

// Error implements error.
func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Unwrap exposes the original error for logging (never sent to clients).
func (e *Error) Unwrap() error { return e.cause }

// WithCause records the underlying error (for logs and errors.Is/As;
// never sent to clients) and returns the error for chaining.
func (e *Error) WithCause(err error) *Error {
	e.cause = err
	return e
}

// WithDetails adds a detail key and returns the error for chaining.
func (e *Error) WithDetails(k string, v any) *Error {
	if e.Details == nil {
		e.Details = make(map[string]any)
	}
	e.Details[k] = v
	return e
}

// ValidateDetails rejects detail values that violate the API contract,
// e.g. an Unauthorized reason outside the three allowed values.
func (e *Error) ValidateDetails() error {
	if e.Code == Unauthorized {
		if r, ok := e.Details["reason"]; ok {
			s, _ := r.(string)
			if s != ReasonSignature && s != ReasonStale && s != ReasonReplayed {
				return fmt.Errorf("apierr: unauthorized reason %q not allowed", s)
			}
		}
	}
	return nil
}

// Body returns the wire shape {"error":{"code","message","details"}}.
// details is omitted when empty.
func (e *Error) Body() any {
	inner := map[string]any{"code": e.Code, "message": e.Message}
	if len(e.Details) > 0 {
		inner["details"] = e.Details
	}
	return map[string]any{"error": inner}
}

// From converts any error into an *Error. API errors pass through; anything
// else becomes a generic internal/500 whose message never leaks the
// original text (reachable only via Unwrap for server logs).
func From(err error) *Error {
	if err == nil {
		return nil
	}
	var ae *Error
	if errors.As(err, &ae) {
		return ae
	}
	return &Error{Code: Internal, Status: 500, Message: "internal error", cause: err}
}

// Status returns the HTTP status for err, defaulting to 500.
func Status(err error) int {
	if err == nil {
		return 500
	}
	var ae *Error
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 500
}
