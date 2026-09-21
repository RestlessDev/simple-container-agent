// SPDX-License-Identifier: Apache-2.0

package atrest

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLoadOrCreateKey_CreatesWith0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "data.key")
	k, err := LoadOrCreateKey(path, rand.Reader)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file perm: got %o, want 600", perm)
	}
	if dirPerm, _ := os.Stat(filepath.Join(dir, "keys")); dirPerm.Mode().Perm() != 0o700 {
		t.Fatalf("key dir perm: got %o, want 700", dirPerm.Mode().Perm())
	}
	if len(k) != 32 {
		t.Fatalf("key length: got %d, want 32", len(k))
	}
	if k == ([32]byte{}) {
		t.Fatalf("key is all zeros")
	}
}

func TestLoadOrCreateKey_ReturnsExistingKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.key")
	k1, err := LoadOrCreateKey(path, rand.Reader)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	k2, err := LoadOrCreateKey(path, rand.Reader)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	if !bytes.Equal(k1[:], k2[:]) {
		t.Fatalf("second load returned a different key")
	}
}

func TestLoadOrCreateKey_RaceCreatesOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.key")
	const n = 16
	keys := make([][32]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = LoadOrCreateKey(path, rand.Reader)
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if !bytes.Equal(keys[i][:], keys[0][:]) {
			t.Fatalf("goroutine %d got a different key", i)
		}
	}
}

func TestLoadOrCreateKey_RejectsWrongSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.key")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x01}, 31), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadOrCreateKey(path, rand.Reader); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("got %v, want ErrKeyFile", err)
	}
}

func TestLoadOrCreateKey_RejectsLoosePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.key")
	// #nosec G306 -- intentionally loose permissions to test rejection.
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x01}, 32), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadOrCreateKey(path, rand.Reader); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("got %v, want ErrKeyFile", err)
	}
}
