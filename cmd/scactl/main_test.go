// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeygenWritesFilesAndPrintsPublicParts(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	code := keygenCmd([]string{"--dir", dir}, &out, &errb)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errb.String())
	}
	for _, name := range []string{"client.crt", "client.key", "sign.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	if !strings.Contains(out.String(), "key_id:") {
		t.Fatalf("stdout = %q, want key_id", out.String())
	}
	if !strings.Contains(out.String(), "ed25519:") {
		t.Fatalf("stdout = %q, want ed25519", out.String())
	}
	if !strings.Contains(out.String(), "role: admin") {
		t.Fatalf("stdout = %q, want role: admin", out.String())
	}
}

func TestKeygenIdempotent(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if code := keygenCmd([]string{"--dir", dir}, &out, &errb); code != 0 {
		t.Fatalf("first run code = %d", code)
	}
	first, _ := os.ReadFile(filepath.Join(dir, "sign.key"))
	var out2, errb2 bytes.Buffer
	if code := keygenCmd([]string{"--dir", dir}, &out2, &errb2); code != 0 {
		t.Fatalf("second run code = %d", code)
	}
	second, _ := os.ReadFile(filepath.Join(dir, "sign.key"))
	if !bytes.Equal(first, second) {
		t.Fatal("keygen is not idempotent: sign.key changed")
	}
}

func TestKeygenRequiresDir(t *testing.T) {
	var out, errb bytes.Buffer
	code := keygenCmd(nil, &out, &errb)
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
}

func TestHelpGolden(t *testing.T) {
	var out, errb bytes.Buffer
	code := newApp().Run([]string{"help"}, &out, &errb)
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	// The help lists every command.
	for _, want := range []string{
		"keygen", "info", "health", "capacity", "wireguard", "rotate-key",
		"upgrade", "decommission", "deploy", "validate", "dry-run", "ls",
		"get", "logs", "stop", "start", "restart", "redeploy", "delete",
		"exec", "hostnames", "metrics", "events", "network", "config",
		"webhooks", "wg", "backup", "restore", "backup-targets",
	} {
		if !strings.Contains(errb.String(), want) {
			t.Fatalf("help missing %q", want)
		}
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	code := newApp().Run([]string{"nope"}, &out, &errb)
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
}
