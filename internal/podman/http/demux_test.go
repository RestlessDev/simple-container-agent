// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
)

// frame builds one multiplexed frame: 8-byte header [stream, 0, 0, 0,
// size_be_uint32] plus payload.
func frame(stream byte, payload []byte) []byte {
	var hdr [8]byte
	hdr[0] = stream
	// #nosec G115 -- test helper; payloads are far below uint32 max.
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	return append(hdr[:], payload...)
}

func TestDemux_SingleFrame(t *testing.T) {
	var got []string
	err := demux(bytes.NewReader(frame(1, []byte("hello\n"))), func(stream string, chunk []byte) {
		got = append(got, stream+":"+string(chunk))
	})
	if err != nil {
		t.Fatalf("demux: %v", err)
	}
	if len(got) != 1 || got[0] != "stdout:hello\n" {
		t.Fatalf("got %v, want [stdout:hello\\n]", got)
	}
}

func TestDemux_MultipleFrames(t *testing.T) {
	// Fixture: stdout "hello world\n", stderr "warn: something\n",
	// stdout "line3\n".
	b, err := os.ReadFile(filepath.Join("testdata", "logs_mux.bin"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var got []string
	err = demux(bytes.NewReader(b), func(stream string, chunk []byte) {
		got = append(got, stream+":"+string(chunk))
	})
	if err != nil {
		t.Fatalf("demux: %v", err)
	}
	want := []string{
		"stdout:hello world\n",
		"stderr:warn: something\n",
		"stdout:line3\n",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d chunks %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chunk %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDemux_SplitsStdoutStderr(t *testing.T) {
	var got []string
	err := demux(bytes.NewReader(append(frame(1, []byte("out")), frame(2, []byte("err"))...)),
		func(stream string, chunk []byte) { got = append(got, stream+":"+string(chunk)) })
	if err != nil {
		t.Fatalf("demux: %v", err)
	}
	want := []string{"stdout:out", "stderr:err"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chunk %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDemux_TruncatedHeader(t *testing.T) {
	err := demux(bytes.NewReader([]byte{1, 0, 0}), func(string, []byte) {})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header: got %v, want ErrUnexpectedEOF", err)
	}
}

func TestDemux_TruncatedPayload(t *testing.T) {
	b := frame(1, []byte("hello world"))
	err := demux(bytes.NewReader(b[:len(b)-3]), func(string, []byte) {})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload: got %v, want ErrUnexpectedEOF", err)
	}
}

func TestDemux_HugeFrameRejected(t *testing.T) {
	var hdr [8]byte
	hdr[0] = 1
	binary.BigEndian.PutUint32(hdr[4:8], maxFrameSize+1)
	err := demux(bytes.NewReader(hdr[:]), func(string, []byte) {})
	if err == nil {
		t.Fatalf("huge frame: want error, got nil")
	}
}

func TestDemux_ZeroLengthFrame(t *testing.T) {
	var got []string
	err := demux(bytes.NewReader(frame(1, nil)), func(stream string, chunk []byte) {
		got = append(got, stream+":"+string(chunk))
	})
	if err != nil {
		t.Fatalf("demux: %v", err)
	}
	if len(got) != 1 || got[0] != "stdout:" {
		t.Fatalf("got %v, want [stdout:]", got)
	}
}

func TestDemux_ChunkedReads(t *testing.T) {
	// OneByteReader proves demux uses io.ReadFull, not a single Read.
	b := append(frame(1, []byte("hello\n")), frame(2, []byte("warn\n"))...)
	var got []string
	err := demux(iotest.OneByteReader(bytes.NewReader(b)), func(stream string, chunk []byte) {
		got = append(got, stream+":"+string(chunk))
	})
	if err != nil {
		t.Fatalf("demux: %v", err)
	}
	want := []string{"stdout:hello\n", "stderr:warn\n"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chunk %d: got %q, want %q", i, got[i], want[i])
		}
	}
}
