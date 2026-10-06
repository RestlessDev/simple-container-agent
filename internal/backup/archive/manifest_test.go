// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func newTestManifest(dk DataKey, backupID string) *apitypes.Manifest {
	return &apitypes.Manifest{
		V:            1,
		BackupID:     backupID,
		DeploymentID: "dep-0",
		AgentID:      "ag-0",
		AgentVersion: "0.0.1-test",
		CreatedAt:    time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC),
		Consistency:  "fsync",
		Cipher:       "AES-256-GCM",
		ChunkSize:    1 << 20,
		Compression:  "zstd",
	}
}

// TestManifestMAC_ComputeAndVerify: the MAC is deterministic, verifies, and
// changes when a non-recipient field changes but not when recipients change.
func TestManifestMAC_ComputeAndVerify(t *testing.T) {
	dk := testDataKey(t)
	m := newTestManifest(dk, "2026-09-20T03-00-00Z")

	mac1, err := ComputeManifestMAC(m, dk)
	if err != nil {
		t.Fatalf("compute: %v", err)
	}
	// Repeat is deterministic.
	mac2, err := ComputeManifestMAC(m, dk)
	if err != nil {
		t.Fatalf("compute2: %v", err)
	}
	if mac1 != mac2 {
		t.Fatalf("mac not deterministic")
	}
	m.MAC = mac1
	if err := VerifyManifestMAC(m, dk); err != nil {
		t.Fatalf("verify own: %v", err)
	}

	// Changing a covered field invalidates.
	mBytes := m.CreatedAt
	m.CreatedAt = mBytes.Add(time.Second)
	m.MAC = ""
	if macChanged, _ := ComputeManifestMAC(m, dk); macChanged == mac1 {
		t.Fatalf("covered field did not change mac")
	}
	_ = mBytes
}

// TestVerifyManifestMAC_WrongKeyOrTamper: a wrong data key or a tampered
// mac field must return ErrManifestMAC.
func TestVerifyManifestMAC_WrongKeyOrTamper(t *testing.T) {
	dk := testDataKey(t)
	other := testDataKey(t)
	m := newTestManifest(dk, "2026-09-20T03-00-00Z")
	mac, _ := ComputeManifestMAC(m, dk)
	m.MAC = mac

	if err := VerifyManifestMAC(m, other); !errors.Is(err, ErrManifestMAC) {
		t.Fatalf("wrong key: got %v, want ErrManifestMAC", err)
	}
	m.MAC = "AA" + mac[2:]
	if err := VerifyManifestMAC(m, dk); !errors.Is(err, ErrManifestMAC) {
		t.Fatalf("tampered mac: got %v, want ErrManifestMAC", err)
	}
	m.MAC = ""
	if err := VerifyManifestMAC(m, dk); !errors.Is(err, ErrManifestMAC) {
		t.Fatalf("empty mac: got %v, want ErrManifestMAC", err)
	}
}

// TestVerifyParts: verifies a manifest whose parts match, and catches size
// and sha256 mismatches.
func TestVerifyParts(t *testing.T) {
	// Build a real stream so part metadata is accurate.
	dk := testDataKey(t)
	data := deterministic(3<<10+17, 0x42)
	var buf bytes.Buffer
	parts, _, err := EncryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", "v/pg", bytes.NewReader(data), &sliceSink{w: &buf}, Options{ChunkSize: 711, ChunksPerPart: 2})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	full := buf.Bytes()
	open := func(name string) (io.ReadCloser, error) {
		o := 0
		for _, p := range parts {
			if p.Name == name {
				return io.NopCloser(bytes.NewReader(full[o : o+int(p.Size)])), nil
			}
			o += int(p.Size)
		}
		return nil, errors.New("no such part " + name)
	}

	m := newTestManifest(dk, "2026-09-20T03-00-00Z")
	for _, p := range parts {
		m.Parts = append(m.Parts, apitypes.ManifestPart{Name: p.Name, Size: p.Size, SHA256: p.SHA256})
	}
	if err := VerifyParts(m, open); err != nil {
		t.Fatalf("verify ok parts: %v", err)
	}

	// Wrong sha256.
	var mismatch ErrPartMismatch
	m2 := *m
	m2.Parts = append([]apitypes.ManifestPart{}, m.Parts...)
	m2.Parts[0].SHA256 = hex.EncodeToString(sha256sum([]byte("x")))
	if err := VerifyParts(&m2, open); !errors.As(err, &mismatch) {
		t.Fatalf("wrong sha256: got %v, want ErrPartMismatch", err)
	}

	// Wrong size.
	m3 := *m
	m3.Parts = append([]apitypes.ManifestPart{}, m.Parts...)
	m3.Parts[0].Size++
	if err := VerifyParts(&m3, open); !errors.As(err, &mismatch) {
		t.Fatalf("wrong size: got %v, want ErrPartMismatch", err)
	}

	// Missing part.
	m4 := *m
	m4.Parts = m.Parts[:1]
	if err := VerifyParts(&m4, func(string) (io.ReadCloser, error) {
		return nil, errors.New("missing")
	}); !errors.As(err, &mismatch) {
		t.Fatalf("missing part: got %v, want ErrPartMismatch", err)
	}
}

// TestAddRecipient_DoesNotInvalidateMac verifies recipient rotation: after
// AddRecipient, the mac stays valid and the new kid is present.
func TestAddRecipient_DoesNotInvalidateMac(t *testing.T) {
	dk := testDataKey(t)
	pub, _, err := sealGenerateKey(t)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	var pubArr [32]byte
	copy(pubArr[:], pub[:32])

	m := newTestManifest(dk, "2026-09-20T03-00-00Z")
	mac, _ := ComputeManifestMAC(m, dk)
	m.MAC = mac
	if err := VerifyManifestMAC(m, dk); err != nil {
		t.Fatalf("pre: %v", err)
	}
	if err := AddRecipient(m, dk, Recipient{KeyID: "kid-new", Pub: pubArr}, rand.Reader); err != nil {
		t.Fatalf("AddRecipient: %v", err)
	}
	if len(m.Recipients) != 1 || m.Recipients[0].KID != "kid-new" {
		t.Fatalf("recipient not added: %+v", m.Recipients)
	}
	// Recipients are excluded from the MAC, so it must still verify.
	if err := VerifyManifestMAC(m, dk); err != nil {
		t.Fatalf("post-recipient mac invalid: %v", err)
	}
}
