// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// validCompose is a minimal compose that passes apitypes validation.
const validCompose = "services:\n  web:\n    image: docker.io/library/nginx:alpine\n"

// createBody builds a JSON create body with a valid base and extra
// fields appended after the compose value.
func createBody(extra string) string {
	return `{"deployment_id":"app-1","compose":` + strconv.Quote(validCompose) + extra + `}`
}

// wantErr is the expected error body of a rejected request.
type wantErr struct {
	status int
	code   string
	param  string // details.parameter, when set
	field  string // details.field, when set
}

// assertError checks the response against the expected error body.
func assertError(t *testing.T, status int, body string, want wantErr) {
	t.Helper()
	if status != want.status {
		t.Fatalf("status: got %d, want %d (body %s)", status, want.status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if eb.Error.Code != want.code {
		t.Fatalf("code: got %q, want %q", eb.Error.Code, want.code)
	}
	if want.param != "" {
		if eb.Error.Details["parameter"] != want.param {
			t.Fatalf("details.parameter: got %v, want %q", eb.Error.Details["parameter"], want.param)
		}
	}
	if want.field != "" {
		if eb.Error.Details["field"] != want.field {
			t.Fatalf("details.field: got %v, want %q", eb.Error.Details["field"], want.field)
		}
	}
}

// postDeployBody appends a post_deploy array to a valid create body.
func postDeployBody(steps string) string {
	return createBody(`,"post_deploy":[` + steps + `]`)
}

func TestValidate_IDPattern(t *testing.T) {
	cases := []struct {
		name string
		id   string
	}{
		{name: "uppercase", id: "Bad_ID"},
		{name: "underscore", id: "app_1"},
		{name: "leading dash", id: "-app"},
		{name: "empty", id: ""},
		{name: "too long", id: strings.Repeat("a", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			body := `{"deployment_id":` + strconv.Quote(tc.id) + `,"compose":` + strconv.Quote(validCompose) + `}`
			status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  "deployment_id",
			})
		})
	}
}

func TestValidate_ComposeRequiredUnlessRestoreFrom(t *testing.T) {
	env := newTestEnv(t)
	status, resp := env.do(env.signer(), "POST", "/v1/deployments",
		[]byte(`{"deployment_id":"app-1"}`))
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidRequest,
		param:  "compose",
	})
}

func TestValidate_ComposeTooLarge(t *testing.T) {
	env := newTestEnv(t)
	big := strings.Repeat("a", apitypes.MaxComposeBytes+1)
	body := `{"deployment_id":"app-1","compose":` + strconv.Quote(big) + `}`
	status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidRequest,
		param:  "compose",
	})
}

func TestValidate_EnvKeyNames(t *testing.T) {
	cases := []struct {
		name string
		key  string
	}{
		{name: "leading digit", key: "1BAD"},
		{name: "dash", key: "bad-key"},
		{name: "dot", key: "bad.key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			body := createBody(`,"env":{` + strconv.Quote(tc.key) + `:"x"}`)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  "env." + tc.key,
			})
		})
	}
}

func TestValidate_HostnamesFormat(t *testing.T) {
	cases := []struct {
		name     string
		hostname string
	}{
		{name: "uppercase", hostname: "BAD.example.com"},
		{name: "underscore", hostname: "bad_host.example.com"},
		{name: "empty label", hostname: "bad..example.com"},
		{name: "too long", hostname: strings.Repeat("a", 254)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			body := createBody(`,"hostnames":[` + strconv.Quote(tc.hostname) + `]`)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  "hostnames[0]",
			})
		})
	}
}

func TestValidate_ResourcesPositive(t *testing.T) {
	cases := []struct {
		name string
		json string
		path string
	}{
		{name: "memory zero", json: `{"memory_bytes":0}`, path: "resources.memory_bytes"},
		{name: "memory negative", json: `{"memory_bytes":-1}`, path: "resources.memory_bytes"},
		{name: "cpu zero", json: `{"cpu_millicores":0}`, path: "resources.cpu_millicores"},
		{name: "disk zero", json: `{"disk_quota_bytes":0}`, path: "resources.disk_quota_bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			body := createBody(`,"resources":` + tc.json)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  tc.path,
			})
		})
	}
}

func TestValidate_UnknownFieldsRejected(t *testing.T) {
	cases := []struct {
		name  string
		extra string
		field string
	}{
		{name: "superseded id", extra: `,"id":"app-1"`, field: "id"},
		{name: "superseded sealed_secrets", extra: `,"sealed_secrets":{}`, field: "sealed_secrets"},
		{name: "typo", extra: `,"hostname":["x.example.com"]`, field: "hostname"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments",
				[]byte(createBody(tc.extra)))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidBody,
				field:  tc.field,
			})
		})
	}
}

func TestValidate_TrailingJSONRejected(t *testing.T) {
	env := newTestEnv(t)
	status, resp := env.do(env.signer(), "POST", "/v1/deployments",
		[]byte(createBody("")+` {}`))
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidBody,
	})
}

func TestValidate_EmptyBodyRejected(t *testing.T) {
	env := newTestEnv(t)
	status, resp := env.do(env.signer(), "POST", "/v1/deployments", nil)
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidBody,
	})
}

func TestValidate_PostDeployIsArray(t *testing.T) {
	env := newTestEnv(t)
	status, resp := env.do(env.signer(), "POST", "/v1/deployments",
		[]byte(createBody(`,"post_deploy":{}`)))
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidBody,
		field:  "post_deploy",
	})
}

func TestValidate_PostDeployServiceRequired(t *testing.T) {
	env := newTestEnv(t)
	status, resp := env.do(env.signer(), "POST", "/v1/deployments",
		[]byte(postDeployBody(`{"script":"#!/bin/sh\n"}`)))
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidRequest,
		param:  "post_deploy[0].service",
	})
}

func TestValidate_PostDeployEnums(t *testing.T) {
	cases := []struct {
		name string
		step string
		path string
	}{
		{name: "on_failure", step: `{"service":"web","script":"x","on_failure":"always"}`, path: "post_deploy[0].on_failure"},
		{name: "run", step: `{"service":"web","script":"x","on_failure":"ignore","run":"always"}`, path: "post_deploy[0].run"},
		{name: "timeout too big", step: `{"service":"web","script":"x","timeout_s":901}`, path: "post_deploy[0].timeout_s"},
		{name: "timeout zero", step: `{"service":"web","script":"x","timeout_s":0}`, path: "post_deploy[0].timeout_s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments",
				[]byte(postDeployBody(tc.step)))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  tc.path,
			})
		})
	}
}

func TestValidate_LabelsLimits(t *testing.T) {
	t.Run("too many labels", func(t *testing.T) {
		env := newTestEnv(t)
		var sb strings.Builder
		sb.WriteString(`,"labels":{`)
		for i := 0; i <= apitypes.MaxLabels; i++ {
			if i > 0 {
				sb.WriteString(",")
			}
			fmt.Fprintf(&sb, "%q:%q", "k"+strconv.Itoa(i), "v")
		}
		sb.WriteString("}")
		status, resp := env.do(env.signer(), "POST", "/v1/deployments",
			[]byte(createBody(sb.String())))
		assertError(t, status, resp, wantErr{
			status: http.StatusBadRequest,
			code:   apierr.InvalidRequest,
			param:  "labels",
		})
	})
	t.Run("key too long", func(t *testing.T) {
		env := newTestEnv(t)
		key := strings.Repeat("k", 64)
		status, resp := env.do(env.signer(), "POST", "/v1/deployments",
			[]byte(createBody(`,"labels":{`+strconv.Quote(key)+`:"v"}`)))
		assertError(t, status, resp, wantErr{
			status: http.StatusBadRequest,
			code:   apierr.InvalidRequest,
			param:  "labels." + key,
		})
	})
	t.Run("value too long", func(t *testing.T) {
		env := newTestEnv(t)
		val := strings.Repeat("v", 254)
		status, resp := env.do(env.signer(), "POST", "/v1/deployments",
			[]byte(createBody(`,"labels":{"k":`+strconv.Quote(val)+`}`)))
		assertError(t, status, resp, wantErr{
			status: http.StatusBadRequest,
			code:   apierr.InvalidRequest,
			param:  "labels.k",
		})
	})
}

func TestValidate_PortsProtocolKindEnums(t *testing.T) {
	cases := []struct {
		name string
		port string
		path string
	}{
		{name: "protocol", port: `{"container_port":80,"protocol":"sctp","kind":"http"}`, path: "services.web.ports[0].protocol"},
		{name: "kind", port: `{"container_port":80,"protocol":"tcp","kind":"grpc"}`, path: "services.web.ports[0].kind"},
		{name: "port zero", port: `{"container_port":0,"protocol":"tcp","kind":"http"}`, path: "services.web.ports[0].container_port"},
		{name: "port too big", port: `{"container_port":70000,"protocol":"tcp","kind":"http"}`, path: "services.web.ports[0].container_port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			body := createBody(`,"services":{"web":{"ports":[` + tc.port + `]}}`)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  tc.path,
			})
		})
	}
}

func TestValidate_TooManyPorts(t *testing.T) {
	env := newTestEnv(t)
	var sb strings.Builder
	sb.WriteString(`,"services":{"web":{"ports":[`)
	for i := 1; i <= apitypes.MaxPortsPerDeployment+1; i++ {
		if i > 1 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"container_port":%d,"protocol":"tcp","kind":"http"}`, i)
	}
	sb.WriteString(`]}}`)
	status, resp := env.do(env.signer(), "POST", "/v1/deployments",
		[]byte(createBody(sb.String())))
	assertError(t, status, resp, wantErr{
		status: http.StatusBadRequest,
		code:   apierr.InvalidRequest,
		param:  "services",
	})
}

func TestValidate_ServiceNamePattern(t *testing.T) {
	cases := []struct {
		name string
		svc  string
	}{
		{name: "space", svc: "Bad Name"},
		{name: "leading dash", svc: "-web"},
		{name: "slash", svc: "web/1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			body := createBody(`,"services":{` + strconv.Quote(tc.svc) + `:{}}`)
			status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
			assertError(t, status, resp, wantErr{
				status: http.StatusBadRequest,
				code:   apierr.InvalidRequest,
				param:  "services." + tc.svc,
			})
		})
	}
}
