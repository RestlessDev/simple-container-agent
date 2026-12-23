// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

var errBroken = errors.New("database closed")

type brokenAgents struct{ AgentStore }

func (brokenAgents) Put(context.Context, AgentRecord) error { return errBroken }
func (brokenAgents) RecordHeartbeat(context.Context, string, apitypes.Heartbeat) error {
	return errBroken
}

type brokenCodes struct{ SetupCodes }

func (brokenCodes) Consume(context.Context, string) (IssueOptions, error) {
	return IssueOptions{}, errBroken
}

// brokenAlloc is an AllocStore of which one call fails.
type brokenAlloc struct {
	*memAllocStore
	get, all, set error
}

func (b brokenAlloc) Get(ctx context.Context, id string) (string, bool, error) {
	if b.get != nil {
		return "", false, b.get
	}
	return b.memAllocStore.Get(ctx, id)
}

func (b brokenAlloc) All(ctx context.Context) (map[string]string, error) {
	if b.all != nil {
		return nil, b.all
	}
	return b.memAllocStore.All(ctx)
}

func (b brokenAlloc) Set(ctx context.Context, id, addr string) error {
	if b.set != nil {
		return b.set
	}
	return b.memAllocStore.Set(ctx, id, addr)
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (brokenBody) Close() error             { return nil }

func TestRegistrar_Failures(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*testing.T, *Registrar)
		want   int
	}{
		"codes": {func(_ *testing.T, r *Registrar) { r.Codes = brokenCodes{r.Codes} }, 500},
		"addresses": {func(_ *testing.T, r *Registrar) {
			r.Alloc = NewOverlayAllocator(mustPrefix("10.77.0.0/16"), nil, brokenAlloc{newMemAllocStore(), nil, nil, errBroken})
		}, 500},
		"peer file": {func(t *testing.T, r *Registrar) {
			file := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			r.Peers = &FilePeerWriter{Dir: file}
		}, 500},
		"agents": {func(_ *testing.T, r *Registrar) { r.Store = brokenAgents{r.Store} }, 500},
		"defaults": {func(_ *testing.T, r *Registrar) {
			r.Config = RegistrationConfig{InitialConfig: r.Config.InitialConfig}
			r.Rand = strings.NewReader("")
		}, 200},
	} {
		r, _, _ := newTestRegistrar(t)
		req := validRegisterRequest(issueCode(t, r))
		c.change(t, r)
		rec := doRegister(t, r, req)
		if rec.Code != c.want || strings.Contains(rec.Body.String(), errBroken.Error()) {
			t.Errorf("%s: %d %s, want %d without the cause", name, rec.Code, rec.Body, c.want)
		}
		if name == "defaults" && !strings.Contains(rec.Body.String(), "10.77.0.0/16") {
			t.Errorf("default overlay: %s", rec.Body)
		}
	}
	r, _, _ := newTestRegistrar(t)
	for name, req := range map[string]*http.Request{
		"method":   httptest.NewRequest(http.MethodGet, RegisterPath, nil),
		"JSON":     httptest.NewRequest(http.MethodPost, RegisterPath, strings.NewReader("[")),
		"no token": httptest.NewRequest(http.MethodPost, RegisterPath, strings.NewReader("{}")),
		"cut off":  httptest.NewRequest(http.MethodPost, RegisterPath, brokenBody{}),
	} {
		rec := httptest.NewRecorder()
		r.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}
	if got := clientIP(&http.Request{RemoteAddr: "pipe"}); got != "pipe" {
		t.Errorf("client without port = %s", got)
	}
}

func TestValidateKeys(t *testing.T) {
	good := validRegisterRequest("t").PublicKeys
	for name, change := range map[string]func(*apitypes.PublicKeys){
		"no sign key":  func(k *apitypes.PublicKeys) { k.Sign = "" },
		"bad sign key": func(k *apitypes.PublicKeys) { k.Sign = "%" },
		"bad enc key":  func(k *apitypes.PublicKeys) { k.Enc = "AAAA" },
		"bad pin":      func(k *apitypes.PublicKeys) { k.TLSSPKI = "sha256:x" },
	} {
		k := good
		change(&k)
		if validateKeys(k) == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.9.0", "0.10.0", true}, {"1.0.0", "0.10.0", false}, {"1.0", "1.0.1", true}, {"1.0.0", "1.0.0", false}} {
		if got := versionLess(c.a, c.b); got != c.want {
			t.Errorf("versionLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestHandlers_Failures(t *testing.T) {
	agents := newFakeAgentStore()
	generation := func(context.Context, string) int64 { return 0 }
	const path = "/api/agents/a1/"
	heartbeat := func(s AgentStore, body string) int {
		ver, priv := newTestVerifier(t, "a1")
		rec := httptest.NewRecorder()
		HeartbeatHandler(s, generation, ver).ServeHTTP(rec, signRequest(t, priv, "a1", http.MethodPost, path+"heartbeat", []byte(body)))
		return rec.Code
	}
	for body, want := range map[string]int{"[": 400, `{"agent_id":"a2"}`: 400, `{"agent_id":"a1"}`: 200} {
		if got := heartbeat(agents, body); got != want {
			t.Errorf("heartbeat %s: status %d, want %d", body, got, want)
		}
	}
	if got := heartbeat(brokenAgents{agents}, `{"agent_id":"a1"}`); got != 500 {
		t.Errorf("a heartbeat that cannot be stored: status %d", got)
	}
	ver, priv := newTestVerifier(t, "a1")
	rec := httptest.NewRecorder()
	HeartbeatHandler(agents, generation, ver).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path+"heartbeat", brokenBody{}))
	if rec.Code != 400 {
		t.Errorf("a heartbeat that is cut off: status %d", rec.Code)
	}

	config := ConfigHandler(brokenConfigs{}, ver)
	for name, c := range map[string]struct {
		req  *http.Request
		want int
	}{
		"unsigned":      {httptest.NewRequest(http.MethodGet, path+"config", nil), 401},
		"another agent": {signRequestNonce(t, priv, "a1", http.MethodGet, "/api/agents/a2/config", nil, "nonce-another-agent"), 400},
		"no agent":      {signRequestNonce(t, priv, "a1", http.MethodGet, "/config", nil, "nonce-without-agent"), 400},
		"broken":        {signRequestNonce(t, priv, "a1", http.MethodGet, path+"config", nil, "nonce-broken-config"), 500},
	} {
		rec := httptest.NewRecorder()
		config.ServeHTTP(rec, c.req)
		if rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, c.want)
		}
	}
}

type brokenConfigs struct{}

func (brokenConfigs) Config(context.Context, string) (apitypes.SignedBundle, bool, error) {
	return apitypes.SignedBundle{}, false, errBroken
}

func TestVerify_MalformedHeaders(t *testing.T) {
	ver, priv := newTestVerifier(t, "a1")
	for header, value := range map[string]string{"X-SCA-Timestamp": "soon", "X-SCA-Nonce": "short", "X-SCA-Signature": "AAAA"} {
		req := signRequest(t, priv, "a1", http.MethodGet, "/x", nil)
		req.Header.Set(header, value)
		_, err := ver.VerifyAgentRequest(req, nil)
		if reason, ok := IsVerifyError(err); !ok || reason != "signature" || err.Error() == "" {
			t.Errorf("%s: %v", header, err)
		}
	}
	if _, ok := IsVerifyError(errBroken); ok {
		t.Error("another error counts as a failed verification")
	}
	lookup := func(string) (ed25519.PublicKey, bool) { return priv.Public().(ed25519.PublicKey), true }
	now := time.Unix(1_700_000_000, 0)
	if _, _, err := VerifyWebhook(httptest.NewRequest(http.MethodPost, "/x", nil), nil, lookup, nil, now); err == nil {
		t.Error("an unsigned webhook: no error")
	}
	body := []byte("[")
	if _, _, err := VerifyWebhook(signRequest(t, priv, "a1", http.MethodPost, "/x", body), body, lookup, nil, now); err == nil {
		t.Error("a webhook that is not a batch: no error")
	}
}

func TestOverlayAllocator_Failures(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]brokenAlloc{
		"get": {newMemAllocStore(), errBroken, nil, nil}, "all": {newMemAllocStore(), nil, errBroken, nil}, "set": {newMemAllocStore(), nil, nil, errBroken},
	} {
		if _, err := NewOverlayAllocator(mustPrefix("10.77.0.0/16"), nil, st).Allocate(ctx, "a"); !errors.Is(err, errBroken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	st := newMemAllocStore()
	st.m["old"] = "not an address"
	v6 := NewOverlayAllocator(mustPrefix("fd00::/126"), []netip.Addr{netip.MustParseAddr("fd00::1")}, st)
	if _, err := v6.Allocate(ctx, "a"); err == nil {
		t.Error("a damaged record: no error")
	}
	if err := v6.Release(ctx, "old"); err != nil {
		t.Fatal(err)
	}
	if got, err := v6.Allocate(ctx, "a"); err != nil || got.String() != "fd00::2" {
		t.Errorf("IPv6 = %v, %v", got, err)
	}
	if got, err := v6.Allocate(ctx, "b"); err == nil {
		t.Errorf("a second address in a full prefix: %v", got)
	}
}

func TestSortedPeerFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"b.conf", "a.conf", ".peer-1.tmp", ".x.conf", "notes"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := SortedPeerFiles(dir); err != nil || strings.Join(got, " ") != "a.conf b.conf" {
		t.Errorf("files = %v, %v", got, err)
	}
	if got, err := SortedPeerFiles(filepath.Join(dir, "missing")); err != nil || got != nil {
		t.Errorf("a missing directory: %v, %v", got, err)
	}
	if _, err := SortedPeerFiles(filepath.Join(dir, "notes")); err == nil {
		t.Error("a file as directory: no error")
	}
	if err := (&FilePeerWriter{Dir: dir}).Remove("missing"); err != nil {
		t.Errorf("removing a missing peer: %v", err)
	}
}

// A restarted control plane still knows which codes are open and used.
func TestSetupCodes_SnapshotRestore(t *testing.T) {
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }
	codes := NewMemorySetupCodes(now, testutil.SeededRand(1)).(*memorySetupCodes)
	ctx := context.Background()
	var tokens []string
	for range 2 {
		code, _, err := codes.Issue(ctx, IssueOptions{BaseURL: "https://cp.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		sc, err := apitypes.DecodeSetupCode(code)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, sc.Token)
	}
	if _, err := codes.Consume(ctx, tokens[0]); err != nil {
		t.Fatal(err)
	}
	restarted := NewMemorySetupCodes(now, strings.NewReader("")).(*memorySetupCodes)
	restarted.Restore(codes.Snapshot())
	if _, err := restarted.Consume(ctx, tokens[0]); !errors.Is(err, ErrBadToken) {
		t.Errorf("the used code: %v", err)
	}
	if _, err := restarted.Consume(ctx, tokens[1]); err != nil {
		t.Errorf("the open code: %v", err)
	}
	if _, _, err := restarted.Issue(ctx, IssueOptions{}); err == nil {
		t.Error("no randomness: no error")
	}
}
