// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/state"
)

var errBroken = errors.New("broken")

type brokenKV struct{ get, put error }

func (b brokenKV) KVGet(context.Context, string) ([]byte, error) { return nil, b.get }
func (b brokenKV) KVPut(context.Context, string, []byte) error   { return b.put }

type noRandomness struct{}

func (noRandomness) Read([]byte) (int, error) { return 0, errBroken }

func ok(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("ETag", "v2")
	_, _ = w.Write([]byte("{}"))
}

func TestConfigPull_Failures(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*ConfigPuller, *state.Store){
		"database":  func(_ *ConfigPuller, st *state.Store) { _ = st.Close() },
		"read ETag": func(p *ConfigPuller, _ *state.Store) { p.ETagStore = NewKVETagStore(brokenKV{get: errBroken}) },
		"store ETag": func(p *ConfigPuller, _ *state.Store) {
			p.ETagStore = NewKVETagStore(brokenKV{state.ErrNotFound, errBroken})
		},
		"signature":  func(p *ConfigPuller, _ *state.Store) { p.Signer.Rnd = noRandomness{} },
		"CP address": func(_ *ConfigPuller, st *state.Store) { setCPURL(t, st, "http://%zz") },
		"CP down":    func(_ *ConfigPuller, st *state.Store) { setCPURL(t, st, "http://127.0.0.1:1") },
	} {
		p, _, st := newConfigPuller(t, ok)
		if err := p.PullNow(ctx); err != nil {
			t.Fatal(err)
		}
		change(p, st)
		if err := p.PullNow(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	p, _, _ := newConfigPuller(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	if err := p.PullNow(ctx); err == nil || !strings.Contains(err.Error(), "418") {
		t.Errorf("status 418: %v", err)
	}
	p, _, _ = newConfigPuller(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Length", "9") })
	if err := p.PullNow(ctx); err == nil {
		t.Error("an answer that is cut off: no error")
	}
}

func setCPURL(t *testing.T, st *state.Store, url string) {
	t.Helper()
	id, _, err := st.GetIdentity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id.CPURL = url
	if err := st.SetIdentity(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestHeartbeat_Failures(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*Heartbeater){
		"database":   func(h *Heartbeater) { _ = h.Store.st.Close() },
		"signature":  func(h *Heartbeater) { h.Signer.Rnd = noRandomness{} },
		"CP address": func(h *Heartbeater) { setCPURL(t, h.Store.st, "http://%zz") },
		"CP down":    func(h *Heartbeater) { setCPURL(t, h.Store.st, "http://127.0.0.1:1") },
	} {
		h, _, _ := newHeartbeater(t, ok)
		if err := h.Beat(ctx); err != nil {
			t.Fatal(err)
		}
		change(h)
		if err := h.Beat(ctx); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	h, _, _ := newHeartbeater(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[")) })
	if err := h.Beat(ctx); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("an answer that is not JSON: %v", err)
	}
}

func TestCheckHost_Failures(t *testing.T) {
	s := storeWithIdentity(t, "m1", "")
	missing := identity.RealIDSource{MachineIDPath: filepath.Join(t.TempDir(), "missing")}
	if err := s.CheckHost(context.Background(), missing); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no machine id: %v", err)
	}
}

func TestResolveInput_RealFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code")
	var fsys OSFS
	if err := fsys.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := fsys.ReadFile(path); err != nil || string(b) != "x" {
		t.Errorf("ReadFile = %q, %v", b, err)
	}
	if info, err := fsys.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("Stat = %v, %v", info, err)
	}
	if err := fsys.Remove(path); err != nil {
		t.Error(err)
	}
	if _, err := ResolveInput(Flags{CPURL: "https://cp.example.com"}, noEnv, newFakeFS()); err == nil {
		t.Error("--cp-url without --token: no error")
	}
	if _, err := ResolveInput(Flags{}, noEnv, newFakeFS()); err == nil {
		t.Error("no setup code anywhere: no error")
	}
}
