// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// CanonicalJSON re-emits raw as canonical JSON: object keys sorted
// lexicographically (by UTF-8 bytes) at every level, no insignificant
// whitespace, UTF-8, arrays in their given order, numbers re-emitted from
// their original literal text (never round-tripped through float64), and
// strings escaped minimally (`\"`, `\\`, control characters as \u00XX;
// `<`, `>`, `&` are not escaped). Top-level keys listed in omitTop are
// removed. Duplicate keys are rejected. This is the canonicalization the
// fleet-config signature and the backup manifest MAC are computed over
// (guide §17.1, §16.2).
func CanonicalJSON(raw []byte, omitTop ...string) ([]byte, error) {
	if err := checkDuplicateKeys(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("apitypes: trailing data after JSON value")
	}
	omit := make(map[string]bool, len(omitTop))
	for _, k := range omitTop {
		omit[k] = true
	}
	var buf bytes.Buffer
	if err := emitCanonical(&buf, v, omit, true); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// checkDuplicateKeys walks raw with the token decoder and rejects any
// object that repeats a key.
func checkDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := walkTokens(dec, make(map[string]bool)); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("apitypes: trailing data after JSON value")
		}
		return err
	}
	return nil
}

// walkTokens consumes one complete value, tracking seen keys per object.
func walkTokens(dec *json.Decoder, seen map[string]bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); ok {
		switch d {
		case '{':
			objSeen := make(map[string]bool)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := keyTok.(string)
				if !ok {
					return fmt.Errorf("apitypes: object key is not a string: %v", keyTok)
				}
				if objSeen[key] {
					return fmt.Errorf("apitypes: duplicate key %q", key)
				}
				objSeen[key] = true
				if err := walkTokens(dec, objSeen); err != nil {
					return err
				}
			}
			_, err := dec.Token() // closing }
			return err
		case '[':
			for dec.More() {
				if err := walkTokens(dec, nil); err != nil {
					return err
				}
			}
			_, err := dec.Token() // closing ]
			return err
		default:
			return fmt.Errorf("apitypes: unexpected delimiter %v", d)
		}
	}
	return nil
}

// emitCanonical writes the canonical form of v. omit applies only at the
// top level of the document.
func emitCanonical(buf *bytes.Buffer, v any, omit map[string]bool, top bool) error {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			if top && omit[k] {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := emitCanonical(buf, t[k], nil, false); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := emitCanonical(buf, e, nil, false); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case string:
		writeCanonicalString(buf, t)
	case json.Number:
		buf.WriteString(t.String())
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case nil:
		buf.WriteString("null")
	default:
		return fmt.Errorf("apitypes: unexpected value %T", v)
	}
	return nil
}

// writeCanonicalString writes s minimally escaped: `\"`, `\\`, and control
// characters as \u00XX. `<`, `>`, `&` and non-ASCII are written as-is
// (UTF-8).
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}
