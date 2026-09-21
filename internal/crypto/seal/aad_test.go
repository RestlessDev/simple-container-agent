// SPDX-License-Identifier: Apache-2.0

package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestAAD_MatchesGuideTable is a table test over testdata/aad_table.json
// (copied from guide §8.2). AAD strings are compared as exact bytes; the
// separator is a literal ASCII '|' (0x7c), no trailing separator, no
// whitespace.
func TestAAD_MatchesGuideTable(t *testing.T) {
	// #nosec G304 -- fixed fixture filename.
	b, err := os.ReadFile(filepath.Join("testdata", "aad_table.json"))
	if err != nil {
		t.Fatalf("read aad_table.json: %v", err)
	}
	var table struct {
		Rows []struct {
			Builder string   `json:"builder"`
			Args    []string `json:"args"`
			AAD     string   `json:"aad"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(b, &table); err != nil {
		t.Fatalf("parse aad_table.json: %v", err)
	}
	for _, row := range table.Rows {
		t.Run(row.Builder, func(t *testing.T) {
			var got []byte
			switch row.Builder {
			case "AADEnvSecret":
				got = AADEnvSecret(row.Args[0])
			case "AADRegistryAuth":
				got = AADRegistryAuth(row.Args[0], row.Args[1])
			case "AADBackupTarget":
				got = AADBackupTarget(row.Args[0])
			case "AADRestoreKey":
				got = AADRestoreKey(row.Args[0])
			case "AADBackupDataKey":
				got = AADBackupDataKey(row.Args[0], row.Args[1])
			default:
				t.Fatalf("unknown builder %q", row.Builder)
			}
			if !bytes.Equal(got, []byte(row.AAD)) {
				t.Fatalf("AAD mismatch: got %q want %q", got, row.AAD)
			}
		})
	}
}

// TestAAD_CrossFieldReplayFails: a ciphertext sealed for one field must not
// open under any other AAD builder, nor under the same builder with a
// different deployment id.
func TestAAD_CrossFieldReplayFails(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sv, err := Seal(pub, []byte("secret"), AADEnvSecret("a"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	attempts := [][]byte{
		AADEnvSecret("b"),
		AADRegistryAuth("a", "ghcr.io"),
		AADBackupTarget("t1"),
		AADRestoreKey("a"),
		AADBackupDataKey("a", "2026-09-20T03-00-00Z"),
	}
	for i, aad := range attempts {
		if _, err := Open(priv, sv, aad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("attempt %d: got %v, want ErrDecrypt", i, err)
		}
	}
}

// TestAAD_RegistryServerIsPartOfAAD: a credential sealed for ghcr.io does
// not open for docker.io; docker.io and index.docker.io are different AAD
// strings here (normalization is the caller's job, task 21).
func TestAAD_RegistryServerIsPartOfAAD(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sv, err := Seal(pub, []byte(`{"username":"u","password":"p"}`), AADRegistryAuth("app-7f3a9c", "ghcr.io"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(priv, sv, AADRegistryAuth("app-7f3a9c", "docker.io")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("ghcr.io seal opened for docker.io: got %v, want ErrDecrypt", err)
	}
	if _, err := Open(priv, sv, AADRegistryAuth("app-7f3a9c", "index.docker.io")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("ghcr.io seal opened for index.docker.io: got %v, want ErrDecrypt", err)
	}
	if _, err := Open(priv, sv, AADRegistryAuth("app-7f3a9c", "ghcr.io")); err != nil {
		t.Fatalf("ghcr.io seal did not open for ghcr.io: %v", err)
	}
}

// TestSealPlaintextShapes_DecodeAsGuideJSON documents the plaintext
// contract: sealing the four JSON shapes from the guide §8.2 table and
// opening them yields bytes that unmarshal into the documented shapes. No
// schema enforcement happens in this package.
func TestSealPlaintextShapes_DecodeAsGuideJSON(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	cases := []struct {
		name string
		aad  []byte
		pt   string
	}{
		{"env_secret", AADEnvSecret("app-7f3a9c"), `{"NAME":"value"}`},
		{"registry_auth", AADRegistryAuth("app-7f3a9c", "ghcr.io"), `{"username":"u","password":"p"}`},
		{"backup_target", AADBackupTarget("b2-main"), `{"access_key_id":"AKIA","secret_access_key":"s3cr3t"}`},
		{"restore_key", AADRestoreKey("app-7f3a9c-new"), `{"kid":"k1","data_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sv, err := Seal(pub, []byte(tc.pt), tc.aad, rand.Reader)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			got, err := Open(priv, sv, tc.aad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			var m map[string]string
			if err := json.Unmarshal(got, &m); err != nil {
				t.Fatalf("opened plaintext is not the documented JSON shape: %v", err)
			}
			if len(m) == 0 {
				t.Fatalf("opened plaintext unmarshaled to an empty object")
			}
		})
	}
}
