// SPDX-License-Identifier: Apache-2.0

package hack

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLicenseHeaders(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..")
	missing, err := missingHeaders(root)
	if err != nil {
		t.Fatalf("missingHeaders(%q): %v", root, err)
	}
	if len(missing) > 0 {
		t.Fatalf("files missing SPDX header:\n%s", strings.Join(missing, "\n"))
	}
}

func TestLicenseHeaders_DetectsMissing(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.go")
	bad := filepath.Join(dir, "bad.sh")
	if err := os.WriteFile(good, []byte("// SPDX-License-Identifier: Apache-2.0\n\npackage x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("#!/bin/sh\necho hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing, err := missingHeaders(dir)
	if err != nil {
		t.Fatalf("missingHeaders(%q): %v", dir, err)
	}
	if len(missing) != 1 || missing[0] != bad {
		t.Fatalf("missing = %v, want exactly [%s]", missing, bad)
	}
}
