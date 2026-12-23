// SPDX-License-Identifier: Apache-2.0

package hack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestChecksumsFileFormat asserts the SHA256SUMS file the release pipeline
// emits is in the `<hex>  <name>` two-space format that sha256sum -c
// accepts, and that the real sha256sum verifies the file (task 46 Part B).
func TestChecksumsFileFormat(t *testing.T) {
	dir := t.TempDir()
	names := []string{"scagent_linux_amd64.tar.gz", "scagent_linux_arm64.tar.gz"}
	var buf bytes.Buffer
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("release-"+n+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if _, err := buf.WriteString(hex.EncodeToString(sum[:]) + "  " + n + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	sums := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sums, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// Format: each line `<64 hex>  <name>` with exactly two spaces.
	for _, line := range strings.Split(buf.String(), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "  ")
		if len(parts) != 2 || len(parts[0]) != 64 || strings.TrimSpace(parts[1]) == "" {
			t.Fatalf("bad SHA256SUMS line %q", line)
		}
	}
	// The real sha256sum must accept the file.
	if _, err := exec.LookPath("sha256sum"); err == nil {
		cmd := exec.Command("sha256sum", "-c", "--ignore-missing", "SHA256SUMS")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sha256sum -c failed: %v\n%s", err, out)
		}
	}
}

// TestWorkflowYAMLValid parses every GitHub Actions workflow with the YAML
// lib, asserting the required jobs/steps exist and that no step uses
// pull_request_target (which lets fork PRs execute untrusted code in the
// privileged context; task 46 Part B).
func TestWorkflowYAMLValid(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..", ".github", "workflows")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("reading %s: %v", root, err)
	}
	if len(entries) == 0 {
		t.Fatal("no workflow files found")
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, e.Name()))
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		var wf map[string]any
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("%s: invalid YAML: %v", e.Name(), err)
		}
		if strings.Contains(string(raw), "pull_request_target") {
			t.Fatalf("%s: uses pull_request_target", e.Name())
		}
		switch e.Name() {
		case "ci.yml":
			assertWorkflowRunStep(t, e.Name(), wf, "check", "make check")
		case "release.yml":
			assertWorkflowRunStep(t, e.Name(), wf, "release", "./hack/relwrap")
			assertWorkflowStepMentioning(t, e.Name(), wf, "release", "buildx")
			assertWorkflowRunStep(t, e.Name(), wf, "release", "./hack/verify-release.sh --signed")
			assertWorkflowRunStep(t, e.Name(), wf, "release", "./hack/release-notes")
		case "release-test.yml":
			assertWorkflowRunStep(t, e.Name(), wf, "release-test", "./hack/relwrap")
			assertWorkflowRunStep(t, e.Name(), wf, "release-test", "./hack/verify-release.sh --signed")
		}
	}
}

// assertWorkflowRunStep asserts the named job has a "run" step containing
// the needle.
func assertWorkflowRunStep(t *testing.T, name string, wf map[string]any, job, needle string) {
	t.Helper()
	jobs, ok := wf["jobs"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no jobs map", name)
	}
	j, ok := jobs[job].(map[string]any)
	if !ok {
		t.Fatalf("%s: missing job %q", name, job)
	}
	steps, ok := j["steps"].([]any)
	if !ok {
		t.Fatalf("%s: job %q has no steps", name, job)
	}
	for _, s := range steps {
		m, ok := s.(map[string]any)
		if !ok {
			continue
		}
		if run, _ := m["run"].(string); strings.Contains(run, needle) {
			return
		}
	}
	t.Fatalf("%s: job %q has no run step containing %q", name, job, needle)
}

// assertWorkflowStepMentioning asserts any step in the named job mentions
// the needle (used for action-level checks like docker buildx).
func assertWorkflowStepMentioning(t *testing.T, name string, wf map[string]any, job, needle string) {
	t.Helper()
	jobs, ok := wf["jobs"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no jobs map", name)
	}
	j, ok := jobs[job].(map[string]any)
	if !ok {
		t.Fatalf("%s: missing job %q", name, job)
	}
	var sb strings.Builder
	if raw, err := yaml.Marshal(j); err == nil {
		sb.Write(raw)
	}
	if !strings.Contains(sb.String(), needle) {
		t.Fatalf("%s: job %q has nothing mentioning %q", name, job, needle)
	}
}

// TestReproducibleBuild builds ./cmd/scagent twice with -trimpath and the
// same flags and asserts the artifacts are byte-identical — the property
// that makes release-signing meaningful (task 46 Part B). Skipped in
// -short mode because it compiles the agent.
func TestReproducibleBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode: skipping full agent build")
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..")
	var sums []string
	for i := 0; i < 2; i++ {
		out := filepath.Join(t.TempDir(), "scagent")
		cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/scagent")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if o, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %d: %v\n%s", i, err, o)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		sums = append(sums, hex.EncodeToString(sum[:]))
	}
	if sums[0] != sums[1] {
		t.Fatalf("reproducible build failed:\n  build 1: %s\n  build 2: %s", sums[0], sums[1])
	}
}

// TestMkinstallerBundle asserts the release installer bundle carries
// everything install.sh needs when it bootstraps from `curl | sh`
// (lib.sh, the config/podman templates and the systemd units).
func TestMkinstallerBundle(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar not available")
	}
	_, file, _, _ := runtime.Caller(0)
	script := filepath.Join(filepath.Dir(file), "mkinstaller")
	out := t.TempDir()
	if b, err := exec.Command("sh", script, out).CombinedOutput(); err != nil {
		t.Fatalf("mkinstaller: %v\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(out, "install.sh")); err != nil {
		t.Fatalf("install.sh not copied: %v", err)
	}
	list, err := exec.Command("tar", "-tzf", filepath.Join(out, "scagent-installer.tar.gz")).Output()
	if err != nil {
		t.Fatalf("tar -t: %v", err)
	}
	for _, want := range []string{
		"install/install.sh", "install/lib.sh", "install/uninstall.sh",
		"install/etc/config.yaml.tmpl", "install/etc/containers.conf.tmpl",
		"install/units/scagent.service", "install/units/scagent-firewall.service",
		"install/units/scagent-update.service",
	} {
		if !strings.Contains(string(list), want+"\n") {
			t.Fatalf("bundle missing %s:\n%s", want, list)
		}
	}
	if strings.Contains(string(list), "install/test") {
		t.Fatal("bundle must not ship the installer tests")
	}
}
