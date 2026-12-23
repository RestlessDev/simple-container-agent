// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

func TestKeyFileCreated0600AndPublicKeyWritten(t *testing.T) {
	keyDir := t.TempDir()
	if err := ensureKeys(keyDir); err != nil {
		t.Fatal(err)
	}
	privPath := filepath.Join(keyDir, "private.key")
	pubPath := filepath.Join(keyDir, "public.key")
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("private.key mode = %o, want 600", info.Mode().Perm())
	}
	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Errorf("public.key mode = %o, want 644", pubInfo.Mode().Perm())
	}
	priv, _ := os.ReadFile(privPath)
	pub, _ := os.ReadFile(pubPath)
	if len(priv) == 0 || len(pub) == 0 {
		t.Error("keys are empty")
	}
	// public.key must be derivable from private.key.
	derived, err := derivePublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if string(derived) != string(pub) {
		t.Error("public.key does not match private.key")
	}
}

func TestKeyFileIdempotent(t *testing.T) {
	keyDir := t.TempDir()
	if err := ensureKeys(keyDir); err != nil {
		t.Fatal(err)
	}
	priv1, _ := os.ReadFile(filepath.Join(keyDir, "private.key"))
	// Second start must not regenerate the private key.
	if err := ensureKeys(keyDir); err != nil {
		t.Fatal(err)
	}
	priv2, _ := os.ReadFile(filepath.Join(keyDir, "private.key"))
	if string(priv1) != string(priv2) {
		t.Error("private.key regenerated on second start")
	}
}

func TestBringUpInterfaceCommands(t *testing.T) {
	runner := sys.NewFakeRunner()
	// Interface does not exist initially.
	runner.On("ip", "link", "show", "wg0").Return(sys.Result{ExitCode: 1}, nil)
	runner.On("ip", "link", "add").Return(sys.Result{}, nil)
	runner.On("ip", "address", "replace").Return(sys.Result{}, nil)
	runner.On("ip", "link", "set").Return(sys.Result{}, nil)

	cfg := config{Interface: "wg0", Address: netip.MustParsePrefix("10.77.1.5/16"), MTU: 1380}
	if err := bringUpInterface(context.Background(), runner, cfg); err != nil {
		t.Fatal(err)
	}
	calls := runner.CallsSnapshot()
	// Expect: link show (fail), link add, address replace, link set mtu, link set up.
	if len(calls) != 5 {
		t.Fatalf("expected 5 calls, got %d: %+v", len(calls), calls)
	}
	if calls[1].Args[0] != "link" || calls[1].Args[1] != "add" || calls[1].Args[2] != "wg0" {
		t.Errorf("call[1] = %+v, want link add wg0 type wireguard", calls[1])
	}
	if calls[2].Args[0] != "address" || calls[2].Args[1] != "replace" {
		t.Errorf("call[2] = %+v, want address replace", calls[2])
	}
	if calls[3].Args[0] != "link" || calls[3].Args[1] != "set" || calls[3].Args[2] != "mtu" {
		t.Errorf("call[3] = %+v, want link set mtu", calls[3])
	}
	if calls[4].Args[0] != "link" || calls[4].Args[1] != "set" || calls[4].Args[2] != "up" {
		t.Errorf("call[4] = %+v, want link set up", calls[4])
	}
}

func TestBringUpInterfaceIdempotent(t *testing.T) {
	runner := sys.NewFakeRunner()
	// Interface already exists.
	runner.On("ip", "link", "show", "wg0").Return(sys.Result{ExitCode: 0}, nil)
	runner.On("ip", "address", "replace").Return(sys.Result{}, nil)
	runner.On("ip", "link", "set").Return(sys.Result{}, nil)

	cfg := config{Interface: "wg0", Address: netip.MustParsePrefix("10.77.1.5/16"), MTU: 1380}
	if err := bringUpInterface(context.Background(), runner, cfg); err != nil {
		t.Fatal(err)
	}
	calls := runner.CallsSnapshot()
	// No link add when the interface exists.
	for _, c := range calls {
		if len(c.Args) >= 2 && c.Args[0] == "link" && c.Args[1] == "add" {
			t.Error("link add should not run when interface exists")
		}
	}
}
