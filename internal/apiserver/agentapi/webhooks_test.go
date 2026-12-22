// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

type testEnv struct {
	t     *testing.T
	api   *apiserver.Server
	clk   *sys.FakeClock
	st    *state.Store
	sg    *testSigner
	ro    *testSigner
	ready *fakeReadiness

	id   *fakeIdentity
	cap  *fakeCapacity
	wg   *fakeWG
	hl   *fakeHealth
	lg   *fakeAgentLogs
	rot  *fakeRotator
	dec  *fakeDecommissioner
	up   *fakeUpgrader
	hr   fakeHostRestart
	feat *fakeFeatures
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	pub, priv, _ := ed25519.GenerateKey(nil)
	roPub, roPriv, _ := ed25519.GenerateKey(nil)
	env := &testEnv{
		t:     t,
		clk:   clk,
		st:    st,
		ready: &fakeReadiness{ok: true},
		sg:    &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"},
		ro:    &testSigner{t: t, clk: clk, priv: roPriv, keyID: "k2"},
		id:    &fakeIdentity{agentID: "agent-1", started: clk.Now().Add(-time.Hour)},
		cap:   &fakeCapacity{},
		wg:    &fakeWG{},
		hl:    &fakeHealth{},
		lg:    &fakeAgentLogs{},
		rot:   &fakeRotator{},
		dec:   &fakeDecommissioner{},
		up:    &fakeUpgrader{},
		feat:  &fakeFeatures{},
	}
	cert, _ := testutil.GenCert(t)
	s := apiserver.New(apiserver.Options{
		Ready: env.ready,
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
		State:        st,
		Identity:     env.id,
		Capacity:     env.cap,
		WG:           env.wg,
		Health:       env.hl,
		Logs:         env.lg,
		Rotator:      env.rot,
		Decommission: env.dec,
		Upgrader:     env.up,
		HostRestart:  &env.hr,
		Features:     env.feat,
		Clock:        clk,
		Version:      "0.1.0",
		Log:          testLogger(),
	})
	env.api = s
	return env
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

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestWebhooks_PutStoresConfig(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.sg, "/v1/agent/webhooks", `{"url":"https://cp.example.com/hook","events":["service.died","service.oom"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	cfg, ok, err := env.st.GetWebhookConfig(context.Background())
	if err != nil || !ok {
		t.Fatalf("config = %+v, %v, %v", cfg, ok, err)
	}
	if cfg.URL != "https://cp.example.com/hook" || len(cfg.Events) != 2 {
		t.Fatalf("stored config = %+v", cfg)
	}
}

func TestWebhooks_DefaultEventsIsAll(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.sg, "/v1/agent/webhooks", `{"url":"https://cp.example.com/hook"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	cfg, ok, _ := env.st.GetWebhookConfig(context.Background())
	if !ok || len(cfg.Events) != 1 || cfg.Events[0] != "*" {
		t.Fatalf("default events = %+v, want [*]", cfg.Events)
	}
}

func TestWebhooks_RejectsNonHTTPS(t *testing.T) {
	env := newTestEnv(t)
	for _, url := range []string{"http://cp.example.com/hook", "ftp://x", "not-a-url", ""} {
		rr := env.put(env.sg, "/v1/agent/webhooks", fmt.Sprintf(`{"url":%q}`, url))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("url %q: status = %d, want 400", url, rr.Code)
		}
	}
}

func TestWebhooks_RejectsUnknownEventType(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.sg, "/v1/agent/webhooks", `{"url":"https://cp.example.com/hook","events":["service.died","bogus.type"]}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
}

func TestWebhooks_RejectsMalformedBody(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.sg, "/v1/agent/webhooks", `{not json`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}

func TestWebhooks_RequiresAdminRole(t *testing.T) {
	env := newTestEnv(t)
	rr := env.put(env.ro, "/v1/agent/webhooks", `{"url":"https://cp.example.com/hook"}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("read-only status = %d, want 403", rr.Code)
	}
}

func TestWebhooks_IdempotentUpsert(t *testing.T) {
	env := newTestEnv(t)
	env.put(env.sg, "/v1/agent/webhooks", `{"url":"https://cp.example.com/hook","events":["service.died"]}`)
	rr := env.put(env.sg, "/v1/agent/webhooks", `{"url":"https://cp.example.com/hook2","events":["*"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	cfg, ok, _ := env.st.GetWebhookConfig(context.Background())
	if !ok || cfg.URL != "https://cp.example.com/hook2" {
		t.Fatalf("config = %+v, want replaced url", cfg)
	}
}

type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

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
