// SPDX-License-Identifier: Apache-2.0

// Package docsdrift contains the documentation-drift guard tests (47b):
// TestDocs_LinksResolve and TestDocs_MakeTargetsMentionedExist. They keep
// the shipped documentation honest by refusing broken relative links and
// references to Makefile targets that do not exist.
package docsdrift

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// repoRoot walks up from the test's working directory to the code repo
// root (the directory that contains the Makefile).
func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "Makefile")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("repository root (with a Makefile) not found above %s", wd)
		}
		dir = parent
	}
}

// mdFiles returns the repository's markdown files, skipping version
// control and worktree directories.
func mdFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	skipDirs := map[string]bool{".git": true, ".kilo": true, "vendor": true}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".md") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return out
}

// markdownLinkRe matches a Markdown hyperlink or reference-style link with
// a relative target.
var markdownLinkRe = regexp.MustCompile(`\]\(([^)#[:space:]]+)\)`)

// TestDocs_LinksResolve verifies that every relative Markdown link in the
// repo's documentation resolves to an existing file (or, for links that
// point at the docs repo, is deferred). Broken internal links defeat the
// point of having docs, so a dangling link is a test failure (47b).
func TestDocs_LinksResolve(t *testing.T) {
	root := repoRoot(t)
	files := mdFiles(t, root)
	if len(files) == 0 {
		t.Fatal("no markdown files found")
	}
	checked := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		text := string(raw)
		dir := filepath.Dir(f)
		for _, m := range markdownLinkRe.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") ||
				strings.HasPrefix(target, "mailto:") || strings.HasPrefix(target, "#") {
				continue // external/anchors handled elsewhere
			}
			// Some docs intentionally link into the sibling docs repo
			// (simple-container-agent-docs); these are relative and live
			// outside this repo, so resolve by walking up the parent chain.
			resolved := filepath.Join(dir, target)
			if _, err := os.Stat(resolved); err != nil {
				if up, ok := resolveInParentChain(root, dir, target); ok {
					_ = up
				} else {
					t.Errorf("%s: broken relative link %q -> %s", f, target, resolved)
				}
			}
			checked++
		}
	}
	if checked == 0 {
		t.Skip("no relative markdown links found to check")
	}
}

// resolveInParentChain tries each ancestor dir of dir up to root (and one
// level above, for the sibling docs repo) appended with target, returning
// true if any exists.
func resolveInParentChain(root, dir, target string) (string, bool) {
	for d := dir; ; {
		if _, err := os.Stat(filepath.Join(d, target)); err == nil {
			return filepath.Join(d, target), true
		}
		if d == root {
			break
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	// One level above the repo root: the sibling simple-container-agent-docs.
	parent := filepath.Dir(root)
	if _, err := os.Stat(filepath.Join(parent, target)); err == nil {
		return filepath.Join(parent, target), true
	}
	return "", false
}

var (
	makeTargetRe = regexp.MustCompile(`(?m)^([a-zA-Z0-9_-]+):`)
	mentionRe    = regexp.MustCompile("`make ([a-zA-Z0-9_-]+)`")
)

// TestDocs_MakeTargetsMentionedExist verifies that every Makefile target
// referenced in the docs actually exists as a Makefile target (47b). A doc
// that tells a user to run a target the Makefile does not provide is
// broken guidance.
func TestDocs_MakeTargetsMentionedExist(t *testing.T) {
	root := repoRoot(t)
	// The authoritative target list comes straight from the Makefile.
	mkRaw, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	realTargets := map[string]bool{}
	for _, m := range makeTargetRe.FindAllStringSubmatch(string(mkRaw), -1) {
		if m[1] != "" {
			realTargets[m[1]] = true
		}
	}
	if len(realTargets) == 0 {
		t.Fatal("no Makefile targets parsed")
	}

	files := mdFiles(t, root)
	checked := 0
	for _, f := range files {
		// Only the docs and README describe targets; skip sprint task
		// files (which are not user instructions).
		rel, _ := filepath.Rel(root, f)
		if isTaskFile(rel) {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, m := range mentionRe.FindAllStringSubmatch(string(raw), -1) {
			name := m[1]
			if name == "" {
				continue
			}
			if !realTargets[name] {
				t.Errorf("%s: mentions make target %q which does not exist in the Makefile", f, name)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Skip("no make-target mentions found in docs")
	}
}

// isTaskFile reports whether rel names a sprint task/plan/checklist file.
func isTaskFile(rel string) bool {
	return strings.Contains(rel, "sprints/") && (strings.Contains(rel, "/tasks/") ||
		strings.HasSuffix(rel, "checklist.md") || strings.HasSuffix(rel, "README.md"))
}
