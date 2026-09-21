// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

func TestRespond_WriteErrorHidesInternalCause(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/x", nil)
	WriteError(rr, req, errors.New("db password=hunter2"))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status: got %d, want 500", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `"code":"internal"`) {
		t.Fatalf("body missing internal code: %s", body)
	}
	if !strings.Contains(body, `"message":"internal error"`) {
		t.Fatalf("body missing generic message: %s", body)
	}
	if strings.Contains(body, "hunter2") {
		t.Fatalf("internal cause leaked to client: %s", body)
	}
}

func TestRespond_WriteErrorPassesAPIError(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/x", nil)
	WriteError(rr, req, apierr.NewCode(apierr.NotFound, "not found"))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status: got %d, want 404", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"code":"not_found"`) {
		t.Fatalf("body: %s", rr.Body.String())
	}
}

func TestRespond_WriteJSON(t *testing.T) {
	rr := httptest.NewRecorder()
	WriteJSON(rr, http.StatusCreated, map[string]string{"id": "x"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("status: got %d, want 201", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type: got %q", ct)
	}
	var m map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("body not JSON: %v", err)
	}
	if m["id"] != "x" {
		t.Fatalf("body: %s", rr.Body.String())
	}
}

func TestRespond_DecodeJSON_UnknownFieldIs400(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/x", strings.NewReader(`{"known":1,"unknown":2}`))
	var v struct {
		Known int `json:"known"`
	}
	if DecodeJSON(rr, req, &v) {
		t.Fatalf("DecodeJSON must fail on unknown fields")
	}
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status: got %d, want 400", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"code":"invalid_body"`) {
		t.Fatalf("body: %s", rr.Body.String())
	}
}

func TestRespond_DecodeJSON_TooLargeIs413(t *testing.T) {
	rr := httptest.NewRecorder()
	big := bytes.Repeat([]byte("x"), apitypes.MaxBodyBytes+1024)
	req := httptest.NewRequest("POST", "/v1/x", bytes.NewReader(big))
	var v any
	if DecodeJSON(rr, req, &v) {
		t.Fatalf("DecodeJSON must fail on an oversized body")
	}
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status: got %d, want 413", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"code":"payload_too_large"`) {
		t.Fatalf("body: %s", rr.Body.String())
	}
}

func TestRespond_DecodeJSON_ValidBody(t *testing.T) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/x", strings.NewReader(`{"known":1}`))
	var v struct {
		Known int `json:"known"`
	}
	if !DecodeJSON(rr, req, &v) {
		t.Fatalf("DecodeJSON failed: %s", rr.Body.String())
	}
	if v.Known != 1 {
		t.Fatalf("decoded: %+v", v)
	}
	if rr.Body.Len() != 0 {
		t.Fatalf("no response should be written on success, got %q", rr.Body.String())
	}
}
