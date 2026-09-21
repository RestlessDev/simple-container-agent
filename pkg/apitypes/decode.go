// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxBodyBytes is the HTTP body limit (1 MiB, guide §7.5, §9.4). The
// server answers 413 payload_too_large above it.
const MaxBodyBytes = 1 << 20

// maxDecodeBytes is Decode's own safety net for direct callers (4 MiB).
const maxDecodeBytes = 4 << 20

// Decode reads a single JSON value from r into v, strictly: unknown fields
// are rejected, trailing data after the value is rejected, and the body is
// limited to maxDecodeBytes. Errors carry the offending field where the
// decoder reports one. Use for request bodies.
func Decode(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxDecodeBytes+1))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("apitypes: empty body")
	}
	if len(data) > maxDecodeBytes {
		return fmt.Errorf("apitypes: body exceeds %d bytes", maxDecodeBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fieldError(err)
	}
	if dec.More() {
		return errors.New("apitypes: trailing data after JSON value")
	}
	return nil
}

// DecodeLenient reads a single JSON value from r into v, ignoring unknown
// fields (clients must ignore unknown response fields, guide §9.1) and
// rejecting trailing data. Use for response bodies.
func DecodeLenient(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("apitypes: trailing data after JSON value")
	}
	return nil
}

// fieldError wraps a decode error, naming the offending field when the
// decoder reports one.
func fieldError(err error) error {
	var ute *json.UnmarshalTypeError
	if errors.As(err, &ute) {
		return fmt.Errorf("apitypes: field %q: %w", ute.Field, err)
	}
	return fmt.Errorf("apitypes: %w", err)
}
