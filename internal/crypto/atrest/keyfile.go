// SPDX-License-Identifier: Apache-2.0

package atrest

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// ErrKeyFile is returned when an existing key file is unusable: wrong
// size, loose permissions, or unreadable. The agent must never silently
// regenerate a key that exists but is untrusted.
var ErrKeyFile = errors.New("atrest: key file unusable")

// LoadOrCreateKey returns the 32-byte data key at path, creating it with
// mode 0600 if it does not exist. Creation is atomic (O_EXCL): on EEXIST
// the existing file is re-read, so concurrent callers all get the same
// key. The parent directory is created with mode 0700. An existing file
// that is not exactly 32 bytes or is world/group-readable is rejected
// with ErrKeyFile.
func LoadOrCreateKey(path string, rnd io.Reader) ([32]byte, error) {
	var out [32]byte
	ok := false
	defer func() {
		if !ok {
			for i := range out {
				out[i] = 0
			}
		}
	}()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return out, err
	}

	// #nosec G304 -- path is the caller-supplied key file path.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case err == nil:
		// We created it: fill with fresh random bytes, fsync, close.
		if _, err := io.ReadFull(rnd, out[:]); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return out, err
		}
		if _, err := f.Write(out[:]); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return out, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return out, err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(path)
			return out, err
		}
		ok = true
		return out, nil
	case errors.Is(err, os.ErrExist):
		// Someone else created it (or it pre-existed): read it back.
		return readKeyFile(path)
	default:
		return out, err
	}
}

// keyReadRetries bounds how long a reader waits for a concurrent creator
// to finish writing the key (the file exists but may still be empty).
const keyReadRetries = 100

func readKeyFile(path string) ([32]byte, error) {
	var out [32]byte
	for attempt := 0; ; attempt++ {
		info, err := os.Stat(path)
		if err != nil {
			return out, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return out, ErrKeyFile
		}
		// #nosec G304 -- path is the caller-supplied key file path.
		b, err := os.ReadFile(path)
		if err != nil {
			return out, err
		}
		if len(b) == len(out) {
			copy(out[:], b)
			return out, nil
		}
		if attempt == keyReadRetries {
			return out, ErrKeyFile
		}
		time.Sleep(time.Millisecond)
	}
}
