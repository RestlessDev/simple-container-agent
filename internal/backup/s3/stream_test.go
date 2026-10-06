// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestClient_UploadStream(t *testing.T) {
	_, u := newFakeS3()
	c := newTestClient(t, u)
	payload := bytes.Repeat([]byte("0123456789abcdef"), 1000) // 16 KiB
	if err := c.UploadStream(context.Background(), "streamy", bytes.NewReader(payload)); err != nil {
		t.Fatalf("upload stream: %v", err)
	}
	got, err := c.GetObjectBytes(context.Background(), "streamy")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("stream payload mismatch: got %d bytes want %d", len(got), len(payload))
	}
}

func TestClient_UploadStreamAbortsOnError(t *testing.T) {
	f, u := newFakeS3()
	c := newTestClient(t, u)
	// A reader that errors partway through.
	broken := &errReader{badAfter: 8, err: context.DeadlineExceeded}
	err := c.UploadStream(context.Background(), "broken", broken)
	if err == nil {
		t.Fatal("expected upload error")
	}
	// The multipart upload must have been aborted (no in-progress parts).
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.parts) != 0 {
		t.Fatalf("expected aborted upload, got %d in progress", len(f.parts))
	}
}

func TestClient_BandwidthCapSlowsUpload(t *testing.T) {
	_, u := newFakeS3()
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	slow := Options{
		Endpoint:                u,
		Region:                  "us-east-1",
		Bucket:                  "test-bucket",
		PathStyle:               true,
		AccessKey:               "AKIDEXAMPLE",
		SecretKey:               &secret,
		Insecure:                true,
		PartSize:                4096,
		BandwidthLimitBytesPerS: 1024, // 1 KiB/s
	}
	c, err := New(slow)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("x"), 4096) // 4 KiB at 1KiB/s => >= ~4s
	start := time.Now()
	if err := c.UploadStream(context.Background(), "capped", bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed.Seconds() < 1.5 {
		t.Fatalf("bandwidth cap not applied: uploaded in %s", elapsed)
	}
}

type errReader struct {
	badAfter int
	err      error
	read     int
}

func (e *errReader) Read(p []byte) (int, error) {
	if e.read >= e.badAfter {
		return 0, e.err
	}
	n := copy(p, strings.Repeat("y", len(p)))
	e.read += n
	return n, nil
}
