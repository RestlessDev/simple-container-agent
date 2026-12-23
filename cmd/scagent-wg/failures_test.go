// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

func TestParseFlags(t *testing.T) {
	t.Setenv("SCA_WG_ADDRESS", "")
	cfg, err := parseFlags([]string{"--address", "10.77.1.5/16", "--poll", "5s"})
	if err != nil {
		t.Fatal(err)
	}
	want := config{
		Interface: "wg0", ListenPort: 51820, KeyDir: "/var/lib/scagent-wg", Address: netip.MustParsePrefix("10.77.1.5/16"),
		PeersDir: "/etc/scagent-wg/peers.d", Poll: 5 * time.Second, MTU: 1380,
	}
	if cfg != want {
		t.Errorf("config = %+v\nwant     %+v", cfg, want)
	}
	for _, args := range [][]string{nil, {"--address", "10.77.1.5"}, {"--no-such-flag"}} {
		if _, err := parseFlags(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if _, err := parseFlags([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
	t.Setenv("SCA_WG_ADDRESS", "10.77.1.6/16")
	if cfg, err := parseFlags(nil); err != nil || cfg.Address.String() != "10.77.1.6/16" {
		t.Errorf("address from the environment = %v, %v", cfg.Address, err)
	}
}

// wg only takes keys of 44 characters. Version 0.2.0 wrote 43.
func TestKeys_FormatOfWG(t *testing.T) {
	dir := t.TempDir()
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if err := ensureKeys(dir); err != nil {
		t.Fatal(err)
	}
	pub := read("public.key")
	if priv := read("private.key"); len(priv) != 44 || len(pub) != 44 {
		t.Errorf("keys of %d and %d characters, want 44", len(priv), len(pub))
	}
	for name, content := range map[string]string{
		"without padding": strings.TrimSuffix(read("private.key"), "="),
		"with a newline":  read("private.key") + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, "private.key"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ensureKeys(dir); err != nil || read("public.key") != pub {
			t.Errorf("a key %s: %v, public key %s, want %s", name, err, read("public.key"), pub)
		}
	}
	for _, bad := range []string{"%", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if err := os.WriteFile(filepath.Join(dir, "private.key"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ensureKeys(dir); err == nil {
			t.Errorf("private key %q: no error", bad)
		}
		if err := syncLoop(context.Background(), config{KeyDir: dir, Poll: time.Second}, sys.NewFakeRunner(), sys.NewFakeClock(time.Now())); err == nil {
			t.Errorf("syncLoop with private key %q: no error", bad)
		}
	}
	file := filepath.Join(dir, "private.key")
	if ensureKeys(file) == nil || ensureKeys(filepath.Join(file, "sub")) == nil {
		t.Error("a file as key directory: no error")
	}
	if _, err := genPrivateKey(strings.NewReader("")); err == nil {
		t.Error("no random numbers: no error")
	}
}

// Each command that sets up the interface can fail, also with only an exit
// status, and then the sidecar does not carry on.
func TestRun_InterfaceFailures(t *testing.T) {
	for _, failing := range [][]string{
		{"link", "add"}, {"address", "replace"}, {"link", "set", "mtu"}, {"link", "set", "up"},
	} {
		cfg, runner, clk := newLoopTestEnv(t)
		runner.On("ip").Return(sys.Result{}, nil)
		runner.On("ip", "link", "show").Return(sys.Result{ExitCode: 1}, nil)
		runner.On("ip", failing...).Return(sys.Result{ExitCode: 2, Stderr: []byte("not permitted\n")}, nil)
		err := run(context.Background(), cfg, runner, clk)
		if err == nil || !strings.Contains(err.Error(), "not permitted") || !strings.Contains(err.Error(), strings.Join(failing, " ")) {
			t.Errorf("ip %v fails: %v", failing, err)
		}
	}
	cfg, runner, clk := newLoopTestEnv(t)
	runner.On("ip").Return(sys.Result{}, errors.New("no ip command"))
	if err := run(context.Background(), cfg, runner, clk); err == nil {
		t.Error("ip cannot start: no error")
	}
	cfg.KeyDir = filepath.Join(cfg.KeyDir, "private.key")
	if err := run(context.Background(), cfg, runner, clk); err == nil {
		t.Error("a bad key directory: no error")
	}
}

// A sync that wg refuses is tried again at the next poll, and leaves no file
// with the private key behind.
func TestLoop_RetriesRefusedSync(t *testing.T) {
	cfg, runner, clk := newLoopTestEnv(t)
	t.Setenv("TMPDIR", t.TempDir())
	runner.On("ip").Return(sys.Result{}, nil)
	runner.On("wg", "syncconf").
		ReturnOnce(sys.Result{ExitCode: 1, Stderr: []byte("Key is not the correct length or format")}, nil).
		Return(sys.Result{}, nil)
	writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, runner, clk) }()
	syncs := func() (paths []string) {
		for _, c := range runner.CallsSnapshot() {
			if c.Name == "wg" {
				paths = append(paths, c.Args[2])
			}
		}
		return paths
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(syncs()) < 2 && time.Now().Before(deadline) {
		clk.Advance(cfg.Poll)
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	paths := syncs()
	if len(paths) != 2 {
		t.Fatalf("%d syncs, want 2", len(paths))
	}
	if _, err := os.Stat(paths[0]); err == nil {
		t.Error("the file of the refused sync is still there")
	}
	if b, err := os.ReadFile(paths[1]); err != nil || !strings.Contains(string(b), "PrivateKey = "+testKey+"\n") {
		t.Errorf("synced config: %v\n%s", err, b)
	}
}

// With two files for one address the first one by name wins, every time.
func TestLoop_OverlapKeepsTheFirst(t *testing.T) {
	for range 20 {
		cfg, runner, clk := newLoopTestEnv(t)
		runner.On("wg", "syncconf").Return(sys.Result{}, nil)
		writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")
		writePeer(t, cfg.PeersDir, "agt_2.conf", "k2", "10.77.0.7")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := syncLoop(ctx, cfg, runner, clk); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(runner.CallsSnapshot()[0].Args[2])
		if err != nil || !strings.Contains(string(b), "k1") || strings.Contains(string(b), "k2") {
			t.Fatalf("applied %v\n%s", err, b)
		}
	}
}

func TestParsePeerFile_Malformed(t *testing.T) {
	dir := t.TempDir()
	const good = "[Peer]\nPublicKey = k\nAllowedIPs = 10.0.0.1/32\n"
	for content, ok := range map[string]bool{
		good: true,
		"# note\n\n[Interface]\nPrivateKey = x\n" + good + "PersistentKeepalive = 25\n": true,
		"":                                      false,
		"[Peer]\nnonsense\n":                    false,
		"[Peer]\nAllowedIPs = 10.0.0.1/32\n":    false,
		"[Peer]\nPublicKey = k\n":               false,
		"[Peer]\nPublicKey = k\nAllowedIPs = ,": false,
		good + "PersistentKeepalive = often\n":  false,
		strings.Repeat("x", 100_000):            false,
	} {
		path := filepath.Join(dir, "p.conf")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := parsePeerFile(path); err == nil != ok {
			t.Errorf("%.60q: %v", content, err)
		}
	}
	if _, err := parsePeerFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file: no error")
	}
	if peers, _, err := readPeersDir(filepath.Join(dir, "missing")); err != nil || len(peers) != 0 {
		t.Errorf("a missing directory = %v, %v; want no peers", peers, err)
	}
	if _, _, err := readPeersDir(filepath.Join(dir, "p.conf")); err == nil {
		t.Error("a file as directory: no error")
	}
	if got := renderSyncConf("k", 1, []peer{{PublicKey: "p", PersistentKeepalive: 25}}); !strings.Contains(got, "PersistentKeepalive = 25") {
		t.Errorf("config:\n%s", got)
	}
}
