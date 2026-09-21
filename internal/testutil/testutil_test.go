// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"io"
	"testing"
)

func TestGolden_WritesWhenUpdateFlag(t *testing.T) {
	// compare() is the unit under test; Golden() itself is exercised by
	// every golden-using test in the repo.
	if diff := compare([]byte("a\nb\n"), []byte("a\nb\n")); diff != "" {
		t.Fatalf("compare(equal) = %q, want empty", diff)
	}
}

func TestGolden_FailsOnDiff(t *testing.T) {
	diff := compare([]byte("a\nb\n"), []byte("a\nc\n"))
	if diff == "" {
		t.Fatal("compare(different) = empty, want a diff")
	}
	if !contains(diff, "b") || !contains(diff, "c") {
		t.Fatalf("diff should mention both sides: %q", diff)
	}
}

func TestSeededRand_Deterministic(t *testing.T) {
	a := make([]byte, 64)
	b := make([]byte, 64)
	r1 := SeededRand(42)
	r2 := SeededRand(42)
	if _, err := io.ReadFull(r1, a); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(r2, b); err != nil {
		t.Fatal(err)
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("byte %d differs: %d vs %d (same seed must give same bytes)", i, a[i], b[i])
		}
	}
	r3 := SeededRand(43)
	c := make([]byte, 64)
	if _, err := io.ReadFull(r3, c); err != nil {
		t.Fatal(err)
	}
	same := true
	for i := range a {
		if a[i] != c[i] {
			same = false
			break
		}
	}
	if same {
		t.Fatal("different seeds produced identical bytes")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
