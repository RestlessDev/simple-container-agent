// SPDX-License-Identifier: Apache-2.0

// Package hack contains repository hygiene checks that run as Go tests,
// such as the SPDX license-header check over every .go and .sh file.
package hack

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// missingHeaders walks root and returns the paths of every .go and .sh file
// whose first three lines do not contain the Apache-2.0 SPDX identifier.
// vendor/ and testdata/ directories are skipped.
func missingHeaders(root string) ([]string, error) {
	var missing []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), ".sh") {
			return nil
		}
		has, err := hasSPDXHeader(path)
		if err != nil {
			return err
		}
		if !has {
			missing = append(missing, path)
		}
		return nil
	})
	return missing, err
}

func hasSPDXHeader(path string) (bool, error) {
	// #nosec G304 -- path comes from filepath.WalkDir, not from user input.
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for i := 0; i < 3 && sc.Scan(); i++ {
		if strings.Contains(sc.Text(), "SPDX-License-Identifier: Apache-2.0") {
			return true, nil
		}
	}
	return false, sc.Err()
}
