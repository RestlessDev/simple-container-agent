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
