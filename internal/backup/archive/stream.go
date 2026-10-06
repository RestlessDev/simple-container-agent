// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// PartInfo describes one encrypted part (guide §16.2): the name, the
// ciphertext size and the hex sha256 of the part's ciphertext.
type PartInfo struct {
	Name   string
	Size   int64
	SHA256 string
}

// PartSink receives parts as they are produced. NewPart is called once
// per part, in order; the returned writer is closed when the part is
// complete.
type PartSink interface {
	NewPart(name string) (io.WriteCloser, error)
}

// Options tunes the chunking. The zero value is the production format:
// 1 MiB chunks, 63 chunks per part (63 × (1 MiB + 16) ≤ 64 MiB).
type Options struct {
	ChunkSize     int // plaintext chunk size (default 1<<20)
	ChunksPerPart int // chunks per part (default 63)
}

func (o Options) chunkSize() int {
	if o.ChunkSize > 0 {
		return o.ChunkSize
	}
	return 1 << 20
}

func (o Options) chunksPerPart() int {
	if o.ChunksPerPart > 0 {
		return o.ChunksPerPart
	}
	return 63
}

// ErrDecrypt is the single opaque error for every decryption failure
// (guide §8.2: the agent gives no oracle about why).
var ErrDecrypt = errors.New("archive: decryption failed")

// EncryptStream encrypts src as one stream (guide §16.2): AES-256-GCM
// over chunkSize plaintext chunks, nonce = 4 zero bytes ‖ 8-byte
// big-endian chunk index (continuing across parts), AAD =
// "<backup_id>|<stream>|" + F (final chunk) or M. Chunks are
// concatenated with no length prefixes; every non-final chunk is
// exactly chunkSize+16 bytes. The stream is cut into parts of
// chunksPerPart chunks, named partBaseName + ".NNN" (three digits).
// It returns the part list (with size and sha256 of each part's
// ciphertext) and the plaintext byte count.
func EncryptStream(dk DataKey, backupID, stream, partBaseName string, src io.Reader, sink PartSink, o Options) ([]PartInfo, int64, error) {
	key := StreamKey(dk, stream)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, err
	}
	chunkSize := o.chunkSize()
	chunksPerPart := o.chunksPerPart()

	var parts []PartInfo
	var plaintextBytes int64
	chunkIndex := 0
	chunksInPart := 0

	// One chunk of look-ahead: the chunk currently held is final iff no
	// bytes follow it in the stream. cur and next use independent buffers
	// so advancing past next does not overwrite the not-yet-written cur.
	curBuf := make([]byte, chunkSize)
	nextBuf := make([]byte, chunkSize)
	cur, curN, err := readChunk(src, curBuf)
	if err != nil {
		return nil, 0, err
	}
	partName := fmt.Sprintf("%s.%03d", partBaseName, len(parts))
	w, err := sink.NewPart(partName)
	if err != nil {
		return nil, 0, err
	}
	hasher := sha256.New()
	partWriter := io.MultiWriter(w, hasher)
	var partSize int64

	writeChunk := func(plaintext []byte, final bool) error {
		nonce := make([]byte, 12)
		binary.BigEndian.PutUint64(nonce[4:], uint64(chunkIndex))
		aad := append([]byte(backupID+"|"+stream+"|"), 'M')
		if final {
			aad[len(aad)-1] = 'F'
		}
		ct := gcm.Seal(nil, nonce, plaintext, aad)
		if _, err := partWriter.Write(ct); err != nil {
			return err
		}
		partSize += int64(len(ct))
		chunkIndex++
		chunksInPart++
		plaintextBytes += int64(len(plaintext))
		if chunksInPart == chunksPerPart && !final {
			if err := w.Close(); err != nil {
				return err
			}
			parts = append(parts, PartInfo{Name: partName, Size: partSize, SHA256: hex.EncodeToString(hasher.Sum(nil))})
			if len(parts) > 999 {
				return ErrTooManyParts
			}
			partName = fmt.Sprintf("%s.%03d", partBaseName, len(parts))
			w, err = sink.NewPart(partName)
			if err != nil {
				return err
			}
			hasher = sha256.New()
			partWriter = io.MultiWriter(w, hasher)
			partSize = 0
			chunksInPart = 0
		}
		return nil
	}

	for {
		next, nextN, err := readChunk(src, nextBuf)
		if err != nil {
			return nil, 0, err
		}
		final := nextN == 0
		if err := writeChunk(cur[:curN], final); err != nil {
			return nil, 0, err
		}
		if final {
			break
		}
		cur, curN = next, nextN
		curBuf, nextBuf = nextBuf, curBuf
	}
	if err := w.Close(); err != nil {
		return nil, 0, err
	}
	parts = append(parts, PartInfo{Name: partName, Size: partSize, SHA256: hex.EncodeToString(hasher.Sum(nil))})
	return parts, plaintextBytes, nil
}

// readChunk reads up to len(buf) bytes into buf and returns the slice
// of bytes read (n == 0 at EOF).
func readChunk(r io.Reader, buf []byte) ([]byte, int, error) {
	n, err := io.ReadFull(r, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return buf[:n], n, nil
	}
	if err != nil {
		return nil, 0, err
	}
	return buf[:n], n, nil
}

// DecryptStream decrypts a stream from its parts (in manifest order)
// into dst. The final chunk of the stream is the last chunk of the last
// part and must carry the F flag; every other chunk carries M. Any
// mismatch, truncation, reordering or tampering returns ErrDecrypt.
func DecryptStream(dk DataKey, backupID, stream string, parts []io.Reader, dst io.Writer, o Options) error {
	key := StreamKey(dk, stream)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	chunkSize := o.chunkSize()
	chunksPerPart := o.chunksPerPart()

	chunkIndex := 0
	for pi, part := range parts {
		lastPart := pi == len(parts)-1
		chunksInPart := 0
	readPart:
		for {
			// A non-final part has exactly chunksPerPart chunks; the
			// last part ends at EOF or a short final chunk.
			if !lastPart && chunksInPart == chunksPerPart {
				break
			}
			chunk := make([]byte, chunkSize+16)
			n, err := io.ReadFull(part, chunk)
			switch {
			case err == io.EOF:
				// No bytes left in this part.
				if !lastPart {
					// A non-final part must have produced its full quota;
					// it did, by the guard above, so this only happens on
					// the last part.
					return ErrDecrypt
				}
				if chunksInPart == 0 {
					// An empty (zero-chunk) final part would make the
					// whole stream empty; the stream's empty case is one
					// empty final chunk, so a truly absent chunk is wrong.
					return ErrDecrypt
				}
				break readPart
			case err == io.ErrUnexpectedEOF:
				// Partial chunk: only valid as the final chunk of the
				// stream shorthand (a short final chunk).
				if !lastPart {
					return ErrDecrypt
				}
				// The chunk is final: nothing (short) can follow.
				if err := openChunk(gcm, chunk[:n], chunkIndex, backupID, stream, true, dst); err != nil {
					return err
				}
				chunkIndex++
				chunksInPart++
				return nil
			case err != nil:
				return ErrDecrypt
			}
			// A full chunk; it is final iff no bytes follow it in the
			// stream's last part.
			final := false
			if lastPart {
				var probe [1]byte
				m, perr := part.Read(probe[:])
				switch {
				case perr == io.EOF && m == 0:
					final = true
				case perr == nil && m == 1:
					part = io.MultiReader(bytes.NewReader(probe[:1]), part)
				default:
					return ErrDecrypt
				}
			}
			if err := openChunk(gcm, chunk, chunkIndex, backupID, stream, final, dst); err != nil {
				return err
			}
			chunkIndex++
			chunksInPart++
			if final {
				return nil
			}
		}
	}
	return ErrDecrypt
}

// openChunk authenticates and opens one ciphertext chunk, writing the
// plaintext to dst. Any auth failure is ErrDecrypt.
func openChunk(gcm cipher.AEAD, ct []byte, chunkIndex int, backupID, stream string, final bool, dst io.Writer) error {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], uint64(chunkIndex))
	aad := append([]byte(backupID+"|"+stream+"|"), 'M')
	if final {
		aad[len(aad)-1] = 'F'
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return ErrDecrypt
	}
	if _, err := dst.Write(pt); err != nil {
		return err
	}
	return nil
}
