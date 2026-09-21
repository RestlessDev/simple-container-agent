// SPDX-License-Identifier: Apache-2.0

package testutil

// SeededRand returns a deterministic byte source for tests. The same seed
// always produces the same bytes. Never use for anything security-related.
func SeededRand(seed int64) *seededReader {
	// #nosec G115 -- deliberate bit-pattern reuse of the seed.
	return &seededReader{next: uint64(seed)}
}

type seededReader struct {
	next uint64
}

func (r *seededReader) Read(p []byte) (int, error) {
	// xorshift64* — deterministic, no math/rand deprecation warnings.
	for i := range p {
		r.next = r.next*6364136223846793005 + 1442695040888963407
		x := r.next
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		p[i] = byte(x * 2685821657736338717 >> 56)
	}
	return len(p), nil
}
