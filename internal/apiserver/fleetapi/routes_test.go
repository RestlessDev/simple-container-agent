// SPDX-License-Identifier: Apache-2.0

package fleetapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/fleet"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

type testEnv struct {
	t     *testing.T
	api   *apiserver.Server
	clk   *sys.FakeClock
	sg    *testSigner
	ro    *testSigner
	apply func(ctx context.Context, raw []byte, source string) (int64, bool, error)
	net   func(ctx context.Context, raw []byte) (int64, bool, error)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, _ := ed25519.GenerateKey(nil)
	roPub, roPriv, _ := ed25519.GenerateKey(nil)
	env := &testEnv{
		t:   t,
		clk: clk,
		sg:  &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"},
		ro:  &testSigner{t: t, clk: clk, priv: roPriv, keyID: "k2"},
	}
	cert, _ := testutil.GenCert(t)
	s := apiserver.New(apiserver.Options{
		Ready: &fakeReadiness{ok: true},
		Cert:  *cert,
		Keys: sign.NewKeySet(
			sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleAdmin},
			sign.PinnedKey{ID: "k2", Pub: roPub, Role: sign.RoleReadOnly},
		),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	Register(s, Deps{
		Apply: func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
			if env.apply != nil {
				return env.apply(ctx, raw, source)
			}
			return 0, false, nil
		},
		ApplyNetworkOnly: func(ctx context.Context, raw []byte) (int64, bool, error) {
			if env.net != nil {
				return env.net(ctx, raw)
			}
			return 0, false, nil
		},
		Log: testLogger(),
	})
	env.api = s
	return env
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type testSigner struct {
	t     *testing.T
	clk   sys.Clock
	priv  ed25519.PrivateKey
	keyID string
	n     int
}

func (s *testSigner) req(method, path string, body []byte) *http.Request {
	s.t.Helper()
	s.n++
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.RequestURI = ""
	sign.Sign(s.priv, s.keyID, req, body, s.clk.Now(), fmt.Sprintf("n%015d", s.n))
	return req
}

func (e *testEnv) do(sg *testSigner, method, path string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, sg.req(method, path, body))
	return rr
}

func (e *testEnv) put(sg *testSigner, path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(sg, "PUT", path, []byte(body))
}

func TestRoutes_FleetEndpointsRegistered(t *testing.T) {
	env := newTestEnv(t)
	routes := strings.Join(env.api.Routes(), "\n")
	for _, want := range []string{
		"PUT /v1/agent/config",
		"PUT /v1/agent/network",
	} {
		if !strings.Contains(routes, want) {
			t.Errorf("route %q not registered; routes:\n%s", want, routes)
		}
	}
}

func TestPutConfig_200AppliedGenerationChanged(t *testing.T) {
	env := newTestEnv(t)
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		if source != "push" {
			t.Errorf("source = %q, want push", source)
		}
		return 43, true, nil
	}
	rr := env.put(env.sg, "/v1/agent/config", `{"generation":43}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["applied_generation"] != float64(43) || got["changed"] != true {
		t.Fatalf("body = %s, want applied_generation 43 changed true", rr.Body.String())
	}
}

func TestPutConfig_200ChangedFalseWhenSame(t *testing.T) {
	env := newTestEnv(t)
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		return 43, false, nil
	}
	rr := env.put(env.sg, "/v1/agent/config", `{"generation":43}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got["applied_generation"] != float64(43) || got["changed"] != false {
		t.Fatalf("body = %s, want applied_generation 43 changed false", rr.Body.String())
	}
}

func TestPutConfig_409StaleGenerationWithDetails(t *testing.T) {
	env := newTestEnv(t)
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		return 0, false, &fleet.StaleGenerationError{Applied: 42}
	}
	rr := env.put(env.sg, "/v1/agent/config", `{"generation":41}`)
	if rr.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", rr.Code, rr.Body.String())
	}
	want := `{"error":{"code":"stale_generation","details":{"applied_generation":42},"message":"stale generation"}}` + "\n"
	if rr.Body.String() != want {
		t.Fatalf("body = %s, want %s", rr.Body.String(), want)
	}
}

func TestPutConfig_422InvalidConfigWithReason(t *testing.T) {
	env := newTestEnv(t)
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		return 0, false, &fleet.InvalidConfigError{Reason: "signature"}
	}
	rr := env.put(env.sg, "/v1/agent/config", `{"generation":43}`)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422: %s", rr.Code, rr.Body.String())
	}
	want := `{"error":{"code":"invalid_config","details":{"reason":"signature"},"message":"invalid config"}}` + "\n"
	if rr.Body.String() != want {
		t.Fatalf("body = %s, want %s", rr.Body.String(), want)
	}
}

func TestPutConfig_400InvalidBody(t *testing.T) {
	env := newTestEnv(t)
	applied := false
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		applied = true
		return 0, false, nil
	}
	rr := env.put(env.sg, "/v1/agent/config", `{not json`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	if applied {
		t.Fatal("Apply called for malformed JSON body")
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	inner := got["error"].(map[string]any)
	if inner["code"] != "invalid_body" {
		t.Fatalf("code = %v, want invalid_body", inner["code"])
	}
}

func TestPutConfig_InternalError(t *testing.T) {
	env := newTestEnv(t)
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		return 0, false, fmt.Errorf("boom")
	}
	rr := env.put(env.sg, "/v1/agent/config", `{"generation":43}`)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: %s", rr.Code, rr.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	inner := got["error"].(map[string]any)
	if inner["code"] != "internal" {
		t.Fatalf("code = %v, want internal", inner["code"])
	}
}

func TestPutConfig_ViewerForbidden(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.ro, "/v1/agent/config", `{"generation":43}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("read-only status = %d, want 403: %s", rr.Code, rr.Body.String())
	}
}

func TestPutNetwork_AppliesOnlyGroupsAndGeneration(t *testing.T) {
	env := newTestEnv(t)
	applied := false
	env.net = func(ctx context.Context, raw []byte) (int64, bool, error) {
		applied = true
		return 43, true, nil
	}
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		t.Fatal("Apply must not be called for PUT /v1/agent/network")
		return 0, false, nil
	}
	rr := env.put(env.sg, "/v1/agent/network", `{"generation":43}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if !applied {
		t.Fatal("ApplyNetworkOnly not called")
	}
}

func TestPutNetwork_SignatureStillCoversWholeBundle(t *testing.T) {
	env := newTestEnv(t)
	body := `{"generation":43,"proxy_groups":{"default":[{"name":"core-1","wg_public_key":"x","tunnel_ip":"10.77.1.5"}]},"signed_by":"k1","signature":"abc"}`
	env.net = func(ctx context.Context, raw []byte) (int64, bool, error) {
		if string(raw) != body {
			t.Fatalf("raw body = %s, want the full bundle unchanged", raw)
		}
		return 43, true, nil
	}
	rr := env.put(env.sg, "/v1/agent/network", body)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

func TestPutNetwork_400InvalidBody(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.sg, "/v1/agent/network", `{not json`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

func TestPutNetwork_ViewerForbidden(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.ro, "/v1/agent/network", `{"generation":43}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("read-only status = %d, want 403: %s", rr.Code, rr.Body.String())
	}
}

func TestGoldenResponses_MatchGuide103(t *testing.T) {
	env := newTestEnv(t)
	env.apply = func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
		return 43, true, nil
	}
	rr := env.put(env.sg, "/v1/agent/config", `{"generation":43}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	pretty, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "put_config_200", append(pretty, '\n'))
}
