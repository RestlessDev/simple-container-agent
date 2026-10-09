// SPDX-License-Identifier: Apache-2.0

package version

import "testing"

func TestString_DefaultValues(t *testing.T) {
	Version = "dev"
	Commit = "none"
	Date = "unknown"
	if got, want := String(), "dev (commit none, built unknown)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func TestString_UsesLdflagsVars(t *testing.T) {
	oldV, oldC, oldD := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = oldV, oldC, oldD
	})
	Version = "v0.1.0"
	Commit = "abc1234"
	Date = "2026-09-21T00:00:00Z"
	if got, want := String(), "v0.1.0 (commit abc1234, built 2026-09-21T00:00:00Z)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func TestSemver_Compare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"0.2.0", "0.1.0", 1},
		{"0.1.0", "0.2.0", -1},
		{"0.1.0", "0.1.0", 0},
		{"1.0.0", "0.9.9", 1},
		{"0.2.0", "0.2.0", 0},
		{"0.2.0", "0.2.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1}, // pre-release < release
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0.0-rc.2", "1.0.0-rc.1", 1},
		{"0.2.0", "0.2", 0},
		{"1.0.0-rc.10", "1.0.0-rc.2", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"2.3.4", "1.10.0", 1},
	}
	for _, tc := range tests {
		if got := Compare(tc.a, tc.b); got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		// antisymmetry
		if got := Compare(tc.b, tc.a); got != -tc.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

func TestBelow_LeadingV(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "v0.1.0"
	if Below("0.1.0") || Below("v0.0.9") {
		t.Fatal("v0.1.0 is not below 0.1.0 or v0.0.9")
	}
	if !Below("0.2.0") || !Below("v0.1.1") {
		t.Fatal("v0.1.0 is below 0.2.0 and v0.1.1")
	}
	if Compare("v1.2.3", "1.2.3") != 0 {
		t.Fatal("Compare ignores the leading v")
	}
}

func TestShort(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "v0.1.0"
	if Short() != "0.1.0" {
		t.Fatalf("Short() = %q", Short())
	}
}
