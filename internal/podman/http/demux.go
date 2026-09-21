// SPDX-License-Identifier: Apache-2.0

package http

import (
	"encoding/binary"
	"fmt"
	"io"
)

// maxFrameSize bounds a single multiplexed frame (16 MiB). Larger frames
// are rejected as corrupt.
const maxFrameSize = 16 << 20

// demux reads the docker/libpod multiplexed stream format: 8-byte header
// [stream_type, 0, 0, 0, size_be_uint32] followed by size payload bytes.
// stream_type: 0=stdin, 1=stdout, 2=stderr. A frame's payload may hold
// several lines or a fraction of a line. A clean EOF between frames ends
// normally; EOF inside a frame is io.ErrUnexpectedEOF.
func demux(r io.Reader, emit func(stream string, chunk []byte)) error {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		size := binary.BigEndian.Uint32(hdr[4:8])
		if size > maxFrameSize {
			return fmt.Errorf("podman: frame too large: %d bytes", size)
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(r, payload); err != nil {
			return err
		}
		switch hdr[0] {
		case 0:
			emit("stdin", payload)
		case 1:
			emit("stdout", payload)
		case 2:
			emit("stderr", payload)
		}
	}
}
