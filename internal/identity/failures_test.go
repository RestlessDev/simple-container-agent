// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Too little randomness, at whatever point, fails and leaves no identity.
func TestLoadOrCreate_NoRandomness(t *testing.T) {
	for n := 0; n < 128; n += 16 {
		dir := t.TempDir()
		if _, _, err := LoadOrCreate(dir, io.LimitReader(seeded(1), int64(n)), testClock()); err == nil {
			t.Errorf("%d bytes: no error", n)
		}
		for _, f := range identityFiles {
			if _, err := os.Stat(filepath.Join(dir, f)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%d bytes: %s was written", n, f)
			}
		}
	}
}

// A damaged file is reported; the identity is never replaced by a new one.
func TestLoadOrCreate_DamagedFiles(t *testing.T) {
	for _, heal := range []bool{false, true} {
		for _, name := range identityFiles {
			if heal && name == tlsCertFile {
				continue // the state in which a missing certificate is made again
			}
			dir := t.TempDir()
			if _, _, err := LoadOrCreate(dir, seeded(1), testClock()); err != nil {
				t.Fatal(err)
			}
			if heal {
				if err := os.Remove(filepath.Join(dir, tlsCertFile)); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadOrCreate(dir, seeded(2), testClock()); err == nil {
				t.Errorf("%s, certificate missing %v: no error", name, heal)
			}
			if b, _ := os.ReadFile(path); !bytes.Equal(b, []byte("damaged")) {
				t.Errorf("%s was replaced", name)
			}
		}
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(file, seeded(1), testClock()); err == nil {
		t.Error("a file as directory: no error")
	}
}

func TestRotate_Failures(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "id")
	id, _, err := LoadOrCreate(dir, seeded(1), testClock())
	if err != nil {
		t.Fatal(err)
	}
	_, pin := id.Current()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := id.Rotate(cancelled, seeded(2), testClock()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if _, err := id.Rotate(context.Background(), bytes.NewReader(nil), testClock()); err == nil {
		t.Error("no randomness: no error")
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := id.Rotate(context.Background(), seeded(2), testClock()); err == nil {
		t.Error("no directory: no error")
	}
	id.NextTLSConfig()
	if _, got := id.Current(); got != pin {
		t.Error("a failed rotation changed the certificate")
	}
}

func TestBinding_Failures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binding.json")
	if err := os.WriteFile(path, []byte("["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckBinding(dir, HostIDs{}); err == nil || errors.Is(err, ErrClone) {
		t.Errorf("a damaged record: %v", err)
	}
	if err := CheckBinding(path, HostIDs{}); err == nil {
		t.Error("a file as directory: no error")
	}
	if _, err := (RealIDSource{MachineIDPath: path, InstanceIDPath: dir}).Read(); err == nil {
		t.Error("an unreadable instance id: no error")
	}
	if _, err := PinFromPublicKey("not a key"); err == nil {
		t.Error("the pin of a string: no error")
	}
}
