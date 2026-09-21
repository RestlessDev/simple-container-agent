// SPDX-License-Identifier: Apache-2.0

// Package secret provides a string type that redacts itself everywhere it
// could leak: fmt, JSON, text marshaling, and structured logging. The value
// is only reachable through Reveal, which callers must use deliberately.
package secret

import (
	"encoding/json"
	"log/slog"
)

// String is a secret string. It prints, marshals, and logs as "[REDACTED]"
// (or "" when empty, so absence stays visible) and only reveals its value
// through Reveal.
type String string

// Reveal returns the underlying secret value.
func (s String) Reveal() string { return string(s) }

func (s String) redacted() string {
	if s == "" {
		return ""
	}
	return "[REDACTED]"
}

// String implements fmt.Stringer.
func (s String) String() string { return s.redacted() }

// GoString implements fmt.GoStringer.
func (s String) GoString() string { return s.redacted() }

// MarshalJSON implements json.Marshaler.
func (s String) MarshalJSON() ([]byte, error) { return json.Marshal(s.redacted()) }

// MarshalText implements encoding.TextMarshaler.
func (s String) MarshalText() ([]byte, error) { return []byte(s.redacted()), nil }

// LogValue implements slog.LogValuer.
func (s String) LogValue() slog.Value { return slog.StringValue(s.redacted()) }
