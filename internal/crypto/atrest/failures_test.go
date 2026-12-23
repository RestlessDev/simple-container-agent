// SPDX-License-Identifier: Apache-2.0

package atrest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOrCreateKey_Failures(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	// Without randomness there is no key, and no file that looks like one.
	if _, err := LoadOrCreateKey(key, strings.NewReader("short")); err == nil {
		t.Error("too little randomness: no error")
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key file was left behind: %v", err)
	}
	if err := os.WriteFile(key, []byte("too short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(key, strings.NewReader("")); !errors.Is(err, ErrKeyFile) {
		t.Errorf("a cut key file: %v", err)
	}
	if _, err := LoadOrCreateKey(filepath.Join(key, "sub", "key"), strings.NewReader("")); err == nil {
		t.Error("a file as directory: no error")
	}
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(filepath.Join(dir, "link"), strings.NewReader("")); err == nil {
		t.Error("a dangling link: no error")
	}
}
