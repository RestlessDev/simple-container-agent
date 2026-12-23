// SPDX-License-Identifier: Apache-2.0

package hack

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// copyRepo copies what a release build needs into a temp dir, so that a
// test can make its own release key.
func copyRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	cmd := exec.Command("cp", "-r", "go.mod", "go.sum", "cmd", "internal", "pkg", "hack", "install", "CHANGELOG.md", root)
	cmd.Dir = ".."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	return root
}

// script runs a program in root and returns its output.
func script(t *testing.T, root string, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = root
	// The copy is no git checkout, but a .git above the temp dir would make
	// go build look for a commit to stamp, and fail.
	cmd.Env = append(os.Environ(), "SCA_RELEASE_KEY=", "SCA_RELEASE_KEY_FILE=", "GOFLAGS=-buildvcs=false")
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestReleaseDryRun runs the release pipeline as release.yml does, with a
// throwaway key.
func TestReleaseDryRun(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode: skipping full agent build")
	}
	const version = "9.9.9"
	root := copyRepo(t)
	dir := filepath.Join("dist", "releases", version)
	verify := []string{"./hack/verify-release.sh", "--signed", dir}

	out, err := script(t, root, nil, "go", "run", "./hack/sign-release", "keygen")
	key := regexp.MustCompile(`SCA_RELEASE_KEY=\S+`).FindString(out)
	if err != nil || key == "" {
		t.Fatalf("keygen: %v (no key printed)", err)
	}

	// Without a key it builds, but the result does not pass as a release.
	if out, err := script(t, root, nil, "./hack/relwrap", version, "linux", "amd64"); err != nil {
		t.Fatalf("relwrap without a key: %v\n%s", err, out)
	}
	if out, err := script(t, root, nil, verify...); err == nil {
		t.Fatalf("an unsigned release passed --signed:\n%s", out)
	}
	if out, err := script(t, root, nil, "./hack/verify-release.sh", dir); err != nil {
		t.Fatalf("checksums of an unsigned release: %v\n%s", err, out)
	}
	// A key that does not work must stop the build.
	if out, err := script(t, root, []string{"SCA_RELEASE_KEY=bm90IGEga2V5"}, "./hack/relwrap", version, "linux", "amd64"); err == nil {
		t.Fatalf("relwrap succeeded with a broken key:\n%s", out)
	}

	for _, arch := range []string{"amd64", "arm64"} {
		out, err := script(t, root, []string{key}, "./hack/relwrap", version, "linux", arch)
		if err != nil {
			t.Fatalf("relwrap %s: %v\n%s", arch, err, out)
		}
		// The printed upgrade request must carry the signature as it is.
		var req struct{ Signature string }
		if err := json.Unmarshal([]byte(out[strings.LastIndex(out, "\n{"):]), &req); err != nil {
			t.Fatalf("printed request: %v\n%s", err, out)
		}
		sig, err := os.ReadFile(filepath.Join(root, dir, "scagent-"+version+"-linux-"+arch+".tar.gz.sig"))
		if err != nil {
			t.Fatal(err)
		}
		if req.Signature != strings.TrimSpace(string(sig)) {
			t.Fatalf("printed signature %q, signed %q", req.Signature, sig)
		}
	}
	if out, err := script(t, root, nil, verify...); err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	for _, f := range []string{
		"install.sh", "scagent-installer.tar.gz", "SHA256SUMS",
		"scagent_linux_amd64.tar.gz", "scagent_linux_arm64.tar.gz",
	} {
		if _, err := os.Stat(filepath.Join(root, dir, f)); err != nil {
			t.Errorf("missing artefact: %v", err)
		}
	}

	// A signature by another key is refused.
	if _, err := script(t, root, nil, "go", "run", "./hack/sign-release", "keygen"); err != nil {
		t.Fatal(err)
	}
	if out, err := script(t, root, nil, verify...); err == nil {
		t.Fatalf("a release signed with another key passed:\n%s", out)
	}
}

// TestReleaseNotes checks the CHANGELOG section release.yml publishes.
func TestReleaseNotes(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "hack"), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("release-notes")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hack", "release-notes"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	log := "# Changelog\n\n## Unreleased\n\n- next\n\n## v0.2.0 - 2026-12-24\n\n- two\n\n## v0.2.0-rc1 - 2026-12-01\n\n- candidate\n\n## v0.1.0\n\n- one\n"
	if err := os.WriteFile(filepath.Join(root, "CHANGELOG.md"), []byte(log), 0o644); err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]string{
		"0.2.0": "\n- two\n\n", "0.2.0-rc1": "\n- candidate\n\n", "0.1.0": "\n- one\n",
	} {
		if out, err := script(t, root, nil, "./hack/release-notes", version); err != nil || out != want {
			t.Errorf("%s: %q, %v; want %q", version, out, err, want)
		}
	}
	for _, version := range []string{"0.3.0", "0.2", "0x2.0"} {
		if out, err := script(t, root, nil, "./hack/release-notes", version); err == nil {
			t.Errorf("%s has no section but got %q", version, out)
		}
	}
}
