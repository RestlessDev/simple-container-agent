// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// cursorVersion is the first byte of every encoded cursor; bumping it
// invalidates old cursors (400) instead of misreading them.
const cursorVersion = 1

// decodeBody decodes the request body strictly (unknown fields
// rejected, 1 MiB limit, trailing data rejected) and answers 400
// invalid_body with details.field naming the offending field when the
// decoder reports one (guide §9.4). Empty bodies are invalid_body.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	body := http.MaxBytesReader(w, r.Body, apitypes.MaxBodyBytes)
	if err := apitypes.Decode(body, v); err != nil {
		writeDecodeError(w, r, err)
		return false
	}
	return true
}

// decodeBodyAllowEmpty is decodeBody for the few endpoints where an
// empty body means "defaults" (redeploy; lifecycle, task 26). A
// non-empty body is decoded strictly, exactly like decodeBody.
func decodeBodyAllowEmpty(w http.ResponseWriter, r *http.Request, v any) bool {
	body := http.MaxBytesReader(w, r.Body, apitypes.MaxBodyBytes)
	data, err := io.ReadAll(body)
	if err != nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.Internal, "read body"))
		return false
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return true
	}
	if err := apitypes.Decode(bytes.NewReader(data), v); err != nil {
		writeDecodeError(w, r, err)
		return false
	}
	return true
}

// writeDecodeError maps a strict decode error onto the guide §9.4 body:
// 413 payload_too_large over the 1 MiB cap, 400 invalid_request for a
// PATCH key outside the patch table (details.parameter), 400
// invalid_body otherwise with details.field when the decoder names one.
func writeDecodeError(w http.ResponseWriter, r *http.Request, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.PayloadTooLarge, "body too large"))
		return
	}
	var pke *apitypes.PatchKeyError
	if errors.As(err, &pke) {
		if pke.UsePUT {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
				"field is not patchable, use PUT").
				WithDetails("parameter", pke.Key))
		} else {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody,
				"unknown field").
				WithDetails("field", pke.Key))
		}
		return
	}
	ae := apierr.NewCode(apierr.InvalidBody, "invalid body")
	if field := decodeField(err); field != "" {
		ae = ae.WithDetails("field", field)
	}
	apiserver.WriteError(w, r, ae)
}

// decodeField extracts the offending field from a strict decode error,
// when the decoder reports one.
func decodeField(err error) string {
	var ute *json.UnmarshalTypeError
	if errors.As(err, &ute) {
		return ute.Field
	}
	msg := err.Error()
	if i := strings.Index(msg, `unknown field "`); i >= 0 {
		rest := msg[i+len(`unknown field "`):]
		if j := strings.Index(rest, `"`); j >= 0 {
			return rest[:j]
		}
	}
	return ""
}

// pathID reads and validates the {id} path segment before any lookup
// (guide §9.1).
func pathID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if !apitypes.IDPattern.MatchString(id) {
		return "", apierr.NewCode(apierr.InvalidRequest, "invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	return id, nil
}

// boolQuery parses a boolean query parameter. Absent means false;
// anything other than exactly true|false is 400 invalid_request.
func boolQuery(r *http.Request, name string) (bool, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return false, nil
	}
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, apierr.NewCode(apierr.InvalidRequest, "must be true or false").
		WithDetails("parameter", name)
}

// parseListFilter parses the GET /deployments query into a ListFilter.
func parseListFilter(r *http.Request) (ListFilter, error) {
	q := r.URL.Query()
	f := ListFilter{Limit: apitypes.ListDefaultLimit}
	if v := q.Get("state"); v != "" {
		if !validState(v) {
			return f, apierr.NewCode(apierr.InvalidRequest, "unknown state").
				WithDetails("parameter", "state")
		}
		f.State = v
	}
	for _, lv := range q["label"] {
		k, v, ok := strings.Cut(lv, "=")
		if !ok || k == "" {
			return f, apierr.NewCode(apierr.InvalidRequest, "label must be key=value").
				WithDetails("parameter", "label")
		}
		if f.Labels == nil {
			f.Labels = map[string]string{}
		}
		f.Labels[k] = v
	}
	if v := q.Get("hostname"); v != "" {
		f.Hostname = v
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > apitypes.ListMaxLimit {
			return f, apierr.NewCode(apierr.InvalidRequest,
				"limit must be within 1..200").
				WithDetails("parameter", "limit")
		}
		f.Limit = n
	}
	if v := q.Get("cursor"); v != "" {
		id, err := decodeCursor(v)
		if err != nil {
			return f, apierr.NewCode(apierr.InvalidRequest, "invalid cursor").
				WithDetails("parameter", "cursor")
		}
		f.Cursor = id
	}
	return f, nil
}

// validState reports whether s is a known deployment state.
func validState(s string) bool {
	switch s {
	case apitypes.StateCreating, apitypes.StateRunning, apitypes.StateStopped,
		apitypes.StateUpdating, apitypes.StateFailed, apitypes.StateDeleting:
		return true
	}
	return false
}

// encodeCursor makes the opaque pagination cursor: base64url of a
// version byte plus the last deployment_id (guide §9.5).
func encodeCursor(id string) string {
	b := make([]byte, 0, 1+len(id))
	b = append(b, byte(cursorVersion))
	b = append(b, id...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// decodeCursor parses a cursor back into the last deployment_id.
func decodeCursor(s string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) < 2 || b[0] != byte(cursorVersion) {
		return "", errors.New("invalid cursor")
	}
	return string(b[1:]), nil
}
