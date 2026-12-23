// SPDX-License-Identifier: Apache-2.0

package docsdrift

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

// distroPodman is the Podman version each distribution release ships.
var distroPodman = map[string]string{
	"Ubuntu 22.04": "3.4.4",
	"Ubuntu 24.04": "4.9.3",
	"Debian 12":    "4.3.1",
	"Debian 13":    "5.4.2",
}

// installerRefuses asks the installer's own check about a Podman version.
func installerRefuses(t *testing.T, root, podman string) bool {
	t.Helper()
	bin := t.TempDir()
	stub := "#!/bin/sh\necho podman version " + podman + "\n"
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `sca_allow_old_podman=0; . "$1"; sca_allow_old_podman=0; sca_check_podman_version; echo accepted`,
		"sh", filepath.Join(root, "install", "lib.sh"))
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.Output()
	if err == nil && string(out) != "accepted\n" {
		t.Fatalf("podman %s: unexpected installer output %q", podman, out)
	}
	return err != nil
}

var (
	// sentenceRe splits text into sentences, table rows and list items.
	sentenceRe = regexp.MustCompile(`[.;]\s|\n\s*\n|\n\s*[|*-]`)
	refusalRe  = regexp.MustCompile(`(?i)too\s+old|not\s+supported|older\s+Podman`)
)

// TestDocs_ListOnlyInstallableOS: the user docs may name an OS that the
// installer refuses (without --allow-old-podman) only to say so.
func TestDocs_ListOnlyInstallableOS(t *testing.T) {
	root := repoRoot(t)
	files := []string{"README.md"}
	for _, dir := range []string{"docs/deploy", "docs/guides"} {
		more, err := filepath.Glob(filepath.Join(root, dir, "*.md"))
		if err != nil || len(more) == 0 {
			t.Fatalf("no docs in %s (%v)", dir, err)
		}
		for _, f := range more {
			rel, _ := filepath.Rel(root, f)
			files = append(files, rel)
		}
	}
	refused := 0
	for name, podman := range distroPodman {
		if !installerRefuses(t, root, podman) {
			continue
		}
		refused++
		for _, f := range files {
			raw, err := os.ReadFile(filepath.Join(root, f))
			if err != nil {
				t.Fatal(err)
			}
			nameRe := regexp.MustCompile(regexp.QuoteMeta(name[:6]) + `\s+(?:[0-9./]+/)?` + regexp.QuoteMeta(name[7:]) + `\b`)
			for _, s := range sentenceRe.Split(string(raw), -1) {
				if nameRe.MatchString(s) && !refusalRe.MatchString(s) {
					t.Errorf("%s offers %s, which the installer refuses (Podman %s): %q", f, name, podman, s)
				}
			}
		}
	}
	if refused == 0 || refused == len(distroPodman) {
		t.Fatalf("installer refuses %d of %d releases; the check does not work", refused, len(distroPodman))
	}
}
