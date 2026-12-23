// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// testKey is a private key in the format of `wg genkey`.
var testKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))

func newLoopTestEnv(t *testing.T) (config, *sys.FakeRunner, *sys.FakeClock) {
	t.Helper()
	keyDir := t.TempDir()
	peersDir := t.TempDir()
	// Write a private key.
	if err := os.WriteFile(filepath.Join(keyDir, "private.key"), []byte(testKey), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{
		Interface:  "wg0",
		ListenPort: 51820,
		KeyDir:     keyDir,
		PeersDir:   peersDir,
		Poll:       2 * time.Second,
	}
	runner := sys.NewFakeRunner()
	clk := sys.NewFakeClock(time.Unix(1_700_000_000, 0))
	return cfg, runner, clk
}

func writePeer(t *testing.T, dir, name, pubkey, ip string) {
	t.Helper()
	content := "[Peer]\nPublicKey = " + pubkey + "\nAllowedIPs = " + ip + "/32\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoop_AppliesNewFile(t *testing.T) {
	cfg, runner, clk := newLoopTestEnv(t)
	runner.On("wg", "syncconf").Return(sys.Result{}, nil)
	writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncLoop(ctx, cfg, runner, clk) }()

	// Advance the clock to trigger a poll.
	clk.Advance(2 * time.Second)
	// Wait for the syncconf call.
	deadline := time.Now().Add(2 * time.Second)
	for len(runner.CallsSnapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if len(runner.CallsSnapshot()) == 0 {
		t.Fatal("no wg syncconf call")
	}
	call := runner.CallsSnapshot()[0]
	if call.Name != "wg" || len(call.Args) < 3 || call.Args[0] != "syncconf" || call.Args[1] != "wg0" {
		t.Fatalf("call = %+v, want wg syncconf wg0 <tmp>", call)
	}
	// The tmp file contents must include the peer.
	tmpPath := call.Args[2]
	content, err := os.ReadFile(tmpPath)
	if err != nil {
		t.Fatalf("tmp file %s: %v", tmpPath, err)
	}
	if !strings.Contains(string(content), "PublicKey = k1") {
		t.Errorf("tmp file missing peer:\n%s", content)
	}
}

func TestLoop_RemovedFileRemovesPeer(t *testing.T) {
	cfg, runner, clk := newLoopTestEnv(t)
	runner.On("wg", "syncconf").Return(sys.Result{}, nil)
	writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncLoop(ctx, cfg, runner, clk) }()

	clk.Advance(2 * time.Second)
	waitForCalls(t, runner, 1)

	// Remove the peer file; the next poll must run syncconf again with no peers.
	os.Remove(filepath.Join(cfg.PeersDir, "agt_1.conf"))
	clk.Advance(2 * time.Second)
	waitForCalls(t, runner, 2)
	cancel()
	<-done

	call := runner.CallsSnapshot()[1]
	content, _ := os.ReadFile(call.Args[2])
	if strings.Contains(string(content), "PublicKey = k1") {
		t.Errorf("removed peer still present:\n%s", content)
	}
}

func TestLoop_BadFileKeepsExistingPeer(t *testing.T) {
	cfg, runner, clk := newLoopTestEnv(t)
	runner.On("wg", "syncconf").Return(sys.Result{}, nil)
	writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncLoop(ctx, cfg, runner, clk) }()

	clk.Advance(2 * time.Second)
	waitForCalls(t, runner, 1)

	// Overwrite with a bad file; the previous peer must be kept.
	os.WriteFile(filepath.Join(cfg.PeersDir, "agt_1.conf"), []byte("[Peer]\nPublicKey = \n"), 0o644)
	clk.Advance(2 * time.Second)
	// No new syncconf should run (the peer set is unchanged).
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	if len(runner.CallsSnapshot()) != 1 {
		t.Errorf("expected no new syncconf after bad file, got %d calls", len(runner.CallsSnapshot()))
	}
}

func TestLoop_NoChangeNoExec(t *testing.T) {
	cfg, runner, clk := newLoopTestEnv(t)
	runner.On("wg", "syncconf").Return(sys.Result{}, nil)
	writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncLoop(ctx, cfg, runner, clk) }()

	clk.Advance(2 * time.Second)
	waitForCalls(t, runner, 1)

	// No change; advance several polls.
	for i := 0; i < 3; i++ {
		clk.Advance(2 * time.Second)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done

	if len(runner.CallsSnapshot()) != 1 {
		t.Errorf("expected exactly 1 syncconf, got %d", len(runner.CallsSnapshot()))
	}
}

func TestLoop_AllowedIPsOverlapRejected(t *testing.T) {
	cfg, runner, clk := newLoopTestEnv(t)
	runner.On("wg", "syncconf").Return(sys.Result{}, nil)
	writePeer(t, cfg.PeersDir, "agt_1.conf", "k1", "10.77.0.7")
	// Second peer claims the same /32.
	writePeer(t, cfg.PeersDir, "agt_2.conf", "k2", "10.77.0.7")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- syncLoop(ctx, cfg, runner, clk) }()

	clk.Advance(2 * time.Second)
	waitForCalls(t, runner, 1)
	cancel()
	<-done

	// Only one peer should be applied (the overlap is rejected).
	call := runner.CallsSnapshot()[0]
	content, _ := os.ReadFile(call.Args[2])
	if strings.Count(string(content), "[Peer]") != 1 {
		t.Errorf("expected 1 peer after overlap rejection, got:\n%s", content)
	}
}

func waitForCalls(t *testing.T, runner *sys.FakeRunner, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for len(runner.CallsSnapshot()) < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(runner.CallsSnapshot()) < n {
		t.Fatalf("expected %d calls, got %d", n, len(runner.CallsSnapshot()))
	}
}
