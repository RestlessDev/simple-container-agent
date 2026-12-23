// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/app"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil/fakecp"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// No test here may start a registered agent: that would change the
// firewall and the network of the machine that runs the tests.

// scagent runs one command and returns its exit code and output.
func scagent(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	var out bytes.Buffer
	copied := make(chan struct{})
	go func() { _, _ = io.Copy(&out, r); close(copied) }()
	code := run(args)
	_ = w.Close()
	<-copied
	_ = r.Close()
	return code, out.String()
}

// host is an installed agent's data directory and config file.
type host struct{ config, data, runtime string }

func newHost(t *testing.T) host {
	t.Helper()
	h := host{config: filepath.Join(t.TempDir(), "config.yaml"), data: t.TempDir(), runtime: t.TempDir()}
	h.write(t, h.data)
	return h
}

func (h host) write(t *testing.T, dataDir string) {
	t.Helper()
	cfg := fmt.Sprintf("agent:\n  data_dir: %s\n  runtime_dir: %s\npodman:\n  socket: %s\nwireguard:\n  allow_direct: true\n",
		dataDir, h.runtime, filepath.Join(h.runtime, "podman.sock"))
	if err := os.WriteFile(h.config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h host) open(t *testing.T) *state.Store {
	t.Helper()
	st, err := state.Open(context.Background(), filepath.Join(h.data, "state.db"), sys.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (h host) register(t *testing.T, id state.Identity) {
	t.Helper()
	st := h.open(t)
	defer func() { _ = st.Close() }()
	if err := st.SetIdentity(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestUsageErrors(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, args := range [][]string{
		{},
		{"nope"},
		{"run", "--nope"},
		{"register", "--nope"},
		{"doctor", "--nope"},
		{"version", "--nope"},
		{"config"},
		{"config", "--nope"},
		{"config", "check", "a", "b"},
		{"update", "--nope"},
		{"update", "extra"},
		{"update", "--check", "--rollback"},
		{"admin-key", "--nope"},
		{"admin-key", "--id", "k2", "--ed25519", key},
		{"admin-key", "add", "extra"},
		{"admin-key", "add", "--id", "k2"},
		{"admin-key", "add", "--id", "k2", "--ed25519", "AAAA"},
		{"admin-key", "add", "--id", "k2", "--ed25519", key, "--role", "root"},
	} {
		if code, out := scagent(t, args...); code != 2 || out == "" {
			t.Errorf("scagent %q = %d, %q; want exit 2 and a message", args, code, out)
		}
	}
}

func TestVersion(t *testing.T) {
	if code, out := scagent(t, "version"); code != 0 || !strings.HasPrefix(out, "scagent ") {
		t.Errorf("version = %d, %q", code, out)
	}
}

func TestConfigCheck(t *testing.T) {
	h := newHost(t)
	if code, out := scagent(t, "config", "check", h.config); code != 0 || !strings.Contains(out, "ok") {
		t.Errorf("valid config = %d, %q", code, out)
	}
	if err := os.WriteFile(h.config, []byte("agent:\n  api_port: 8443\nports:\n  range: [20000, 10000]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := scagent(t, "config", "check", h.config); code != app.ExitConfig || !strings.Contains(out, ":4:") {
		t.Errorf("invalid config = %d, %q; want exit %d and line 4", code, out, app.ExitConfig)
	}
	if code, _ := scagent(t, "config", "check", t.TempDir()); code != app.ExitConfig {
		t.Errorf("a directory as config = %d, want %d", code, app.ExitConfig)
	}
}

// Every command that reads the config or the data directory reports when
// it cannot, instead of carrying on with defaults.
func TestBrokenInstall(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	commands := map[string]struct {
		args            []string
		badConfig, data int
	}{
		"run":       {[]string{"run"}, app.ExitConfig, app.ExitError},
		"doctor":    {[]string{"doctor"}, app.ExitConfig, app.ExitError},
		"register":  {[]string{"register", "--cp-url", "http://127.0.0.1:1", "--token", "t", "--allow-insecure-cp"}, app.ExitConfig, app.ExitError},
		"admin-key": {[]string{"admin-key", "add", "--id", "k2", "--ed25519", key}, 2, 1},
		"update":    {[]string{"update", "--check"}, 1, 0},
		"rollback":  {[]string{"update", "--rollback"}, 1, 0},
	}
	for name, c := range commands {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			args := append(c.args, "--config", h.config)
			// A file where the data directory should be.
			h.write(t, h.config)
			if code, out := scagent(t, args...); code != c.data {
				t.Errorf("unusable data directory = %d, %q; want %d", code, out, c.data)
			}
			if err := os.WriteFile(h.config, []byte("agent: ["), 0o600); err != nil {
				t.Fatal(err)
			}
			if code, out := scagent(t, args...); code != c.badConfig {
				t.Errorf("bad config = %d, %q; want %d", code, out, c.badConfig)
			}
		})
	}
}

// systemd decides what to do from these exit codes.
func TestRun_ExitCodes(t *testing.T) {
	h := newHost(t)
	code, out := scagent(t, "run", "--config", h.config)
	if code != app.ExitUnreg || !strings.Contains(out, "scagent register") {
		t.Errorf("unregistered = %d, %q; want %d", code, out, app.ExitUnreg)
	}
	if b, err := os.ReadFile(filepath.Join(h.data, "agent.log")); err != nil || !strings.Contains(string(b), "not registered") {
		t.Errorf("agent.log = %q, %v", b, err)
	}
	h.register(t, state.Identity{AgentID: "agt_1", MachineID: "another machine", CloudInstanceID: "another instance"})
	code, out = scagent(t, "run", "--config", h.config)
	if code != app.ExitMismatch || !strings.Contains(out, "identity_mismatch") {
		t.Errorf("cloned VM = %d, %q; want %d", code, out, app.ExitMismatch)
	}
}

func TestParseLevel(t *testing.T) {
	for s, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError, "": slog.LevelInfo,
	} {
		if got := parseLevel(s); got != want {
			t.Errorf("parseLevel(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestDoctor_ReportsFailures(t *testing.T) {
	h := newHost(t)
	code, out := scagent(t, "doctor", "--config", h.config)
	if code != app.ExitError {
		t.Errorf("doctor without Podman = %d, want %d", code, app.ExitError)
	}
	for _, want := range []string{"FAIL  podman", "ok   state"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing from:\n%s", want, out)
		}
	}
}

func TestRegister(t *testing.T) {
	h, cp := newHost(t), fakecp.New(t)
	t.Setenv("SCA_SETUP_CODE", "")
	if code, out := scagent(t, "register", "--config", h.config, "--cp-url", cp.URL()); code != 1 || !strings.Contains(out, "--token") {
		t.Errorf("without a token = %d, %q", code, out)
	}
	args := []string{"register", "--config", h.config, "--cp-url", cp.URL(), "--token", "tok"}
	if code, out := scagent(t, args...); code != 1 || !strings.Contains(out, "https") {
		t.Errorf("plain http = %d, %q; want a refusal", code, out)
	}
	args = append(args, "--allow-insecure-cp")
	code, out := scagent(t, args...)
	if code != 0 || !strings.Contains(out, "NOT encrypted") || !strings.Contains(out, "registered agent agt_01HZXK3M9P") {
		t.Fatalf("register = %d, %q", code, out)
	}
	if reqs := cp.RegisterRequests(); len(reqs) != 1 || reqs[0].Token != "tok" || reqs[0].PublicKeys.Sign == "" {
		t.Errorf("requests = %+v", reqs)
	}
	// The installer runs it again on every upgrade.
	if code, out := scagent(t, args...); code != 0 || !strings.Contains(out, "already") {
		t.Errorf("registering again = %d, %q; want exit 0", code, out)
	}
	if n := len(cp.RegisterRequests()); n != 1 {
		t.Errorf("the control plane saw %d registrations", n)
	}
}

func TestAdminKey(t *testing.T) {
	h := newHost(t)
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	add := func(id string, b byte, role string) (int, string) {
		return scagent(t, "admin-key", "add", "--config", h.config, "--id", id, "--ed25519", key(b), "--role", role)
	}
	if code, out := add("k2", 2, "admin"); code != 1 || !strings.Contains(out, "not registered") {
		t.Errorf("unregistered = %d, %q", code, out)
	}
	h.register(t, state.Identity{AgentID: "agt_1", CPKeys: []state.CPKey{{ID: "k1", Ed25519: key(1), Role: "admin"}}})
	for _, k := range []struct {
		b    byte
		role string
	}{{2, "admin"}, {3, "read-only"}} { // the second replaces the first
		if code, out := add("k2", k.b, k.role); code != 0 {
			t.Fatalf("add = %d, %q", code, out)
		}
	}
	st := h.open(t)
	defer func() { _ = st.Close() }()
	rec, _, err := st.GetIdentity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []state.CPKey{{ID: "k1", Ed25519: key(1), Role: "admin"}, {ID: "k2", Ed25519: key(3), Role: "read-only"}}
	if fmt.Sprint(rec.CPKeys) != fmt.Sprint(want) {
		t.Errorf("keys = %+v, want %+v", rec.CPKeys, want)
	}
}

func TestUpdateCheck(t *testing.T) {
	h := newHost(t)
	if code, out := scagent(t, "update", "--config", h.config); code != 0 || !strings.Contains(out, "auto-update") {
		t.Errorf("update = %d, %q", code, out)
	}
}

// upgradeHost is a host with binaries of its own and a systemctl that only
// records its arguments.
func upgradeHost(t *testing.T) (h host, bin, calls string) {
	t.Helper()
	h = newHost(t)
	bin = t.TempDir()
	old := binDir
	binDir = bin
	t.Cleanup(func() { binDir = old })
	path := t.TempDir()
	calls = filepath.Join(path, "calls")
	script := fmt.Sprintf("#!/bin/sh\necho \"$@\" >> '%s'\n", calls)
	if err := os.WriteFile(filepath.Join(path, "systemctl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path+":/usr/bin:/bin")
	for name, content := range map[string]string{"scagent": "new", "scagent.prev": "old"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return h, bin, calls
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func TestRollback_LeavesAConfirmedUpgradeAlone(t *testing.T) {
	h, bin, calls := upgradeHost(t)
	if code, out := scagent(t, "update", "--rollback", "--config", h.config); code != 0 || !strings.Contains(out, "nothing to do") {
		t.Errorf("rollback = %d, %q", code, out)
	}
	if got := readFile(t, filepath.Join(bin, "scagent")); got != "new" {
		t.Errorf("the binary is now %q", got)
	}
	if got := readFile(t, calls); got != "" {
		t.Errorf("systemctl %s", got)
	}
}

func TestRollback_RestoresAndRestarts(t *testing.T) {
	h, bin, calls := upgradeHost(t)
	ctx := context.Background()
	st := h.open(t)
	svc := &ops.Service{Store: st, Clock: sys.RealClock{}, Rand: rand.Reader}
	upgrade, err := svc.Start(ctx, "", apitypes.OpAgentUpgrade)
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.Start(ctx, "app", apitypes.OpDeploymentCreate)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if err := os.WriteFile(app.UpgradeJournalPath(h.data), []byte(`{"op":"x","swapped":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := scagent(t, "update", "--rollback", "--config", h.config); code != 0 {
		t.Errorf("rollback = %d, %q", code, out)
	}
	if got := readFile(t, filepath.Join(bin, "scagent")); got != "old" {
		t.Errorf("the binary is %q, want the previous one", got)
	}
	if got := readFile(t, calls); got != "restart scagent\n" {
		t.Errorf("systemctl calls = %q", got)
	}
	st = h.open(t)
	defer func() { _ = st.Close() }()
	svc.Store = st
	for id, want := range map[string]string{upgrade.ID: apitypes.OpFailed, other.ID: apitypes.OpPending} {
		if op, err := svc.Get(ctx, id); err != nil || op.State != want {
			t.Errorf("operation %s is %s, %v; want %s", op.Kind, op.State, err, want)
		}
	}
}

// Without a previous binary, or with a failing systemctl, the watchdog
// says so.
func TestRollback_Failures(t *testing.T) {
	h, bin, _ := upgradeHost(t)
	if err := os.WriteFile(app.UpgradeJournalPath(h.data), []byte(`{"op":"x","swapped":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, out := scagent(t, "update", "--rollback", "--config", h.config); !strings.Contains(out, "restart:") {
		t.Errorf("no systemctl: %q", out)
	}
	if err := os.Remove(filepath.Join(bin, "scagent")); err != nil {
		t.Fatal(err)
	}
	if _, out := scagent(t, "update", "--rollback", "--config", h.config); !strings.Contains(out, "no previous binary") {
		t.Errorf("no previous binary: %q", out)
	}
	if err := os.Remove(filepath.Join(h.data, "state.db")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(h.data, "state.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := scagent(t, "update", "--rollback", "--config", h.config); code != 1 || !strings.Contains(out, "open state") {
		t.Errorf("unreadable database = %d, %q", code, out)
	}
}

func TestSdNotify(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := sdNotify("READY=1"); err != nil {
		t.Errorf("without systemd: %v", err)
	}
	dir, err := os.MkdirTemp("", "sca") // t.TempDir may exceed the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "notify")
	t.Setenv("NOTIFY_SOCKET", sock)
	if err := sdNotify("READY=1"); err == nil {
		t.Error("a missing socket: no error")
	}
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if err := sdNotify("READY=1"); err != nil {
		t.Fatal(err)
	}
	_ = ln.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	if n, err := ln.Read(buf); err != nil || string(buf[:n]) != "READY=1" {
		t.Errorf("notification = %q, %v", buf[:n], err)
	}
}
