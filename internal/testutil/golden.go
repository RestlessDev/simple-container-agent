// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "update golden files")

// Golden compares got against testdata/<name>.golden relative to the test's
// package directory, failing with a diff on mismatch. With -update it
// (re)writes the golden file instead.
func Golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	// #nosec G304 -- path is built from the fixed testdata dir and name.
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden file %s: %v (run with -update to create it)", path, err)
	}
	if diff := compare(want, got); diff != "" {
		t.Fatalf("golden mismatch for %s:\n%s", name, diff)
	}
}

// compare returns a unified diff of want vs got, or "" when equal.
func compare(want, got []byte) string {
	return cmp.Diff(string(want), string(got))
}
