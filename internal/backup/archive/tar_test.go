// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// buildTree creates a small volume tree: nested dirs, files, a symlink and
// an executable bit, so the round trip can check structure, content, links
// and modes.
func buildTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "data", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "nested", "inner.txt"), []byte("inner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("hello.txt", filepath.Join(dir, "data", "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "data", "hello.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestTarUntar_RoundTrip archives a tree and restores it into a fresh
// location; contents, hierarchy, symlink and the exec bit must survive.
func TestTarUntar_RoundTrip(t *testing.T) {
	src := buildTree(t)
	var buf bytes.Buffer
	if err := TarVolume(context.Background(), src, &buf, TarOptions{}); err != nil {
		t.Fatalf("TarVolume: %v", err)
	}
	dst := t.TempDir()
	if err := UntarVolume(context.Background(), bytes.NewReader(buf.Bytes()), dst, UntarOptions{}); err != nil {
		t.Fatalf("UntarVolume: %v", err)
	}

	for _, want := range []string{"data/hello.txt", "data/link.txt", "data/nested/inner.txt", "data/nested"} {
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(want))); err != nil {
			t.Fatalf("missing %s: %v", want, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dst, "data", "hello.txt"))
	if err != nil || string(b) != "hello\n" {
		t.Fatalf("hello.txt=%q err=%v", b, err)
	}
	fi, err := os.Stat(filepath.Join(dst, "data", "hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&0o100 == 0 {
		t.Fatalf("exec bit lost: %v", fi.Mode())
	}
	ti, err := os.Stat(filepath.Join(dst, "data", "link.txt"))
	if err != nil || !ti.Mode().IsRegular() {
		t.Fatalf("link target should resolve to a regular file; err=%v mode=%v", err, ti.Mode())
	}
	lb, err := os.ReadFile(filepath.Join(dst, "data", "link.txt"))
	if err != nil || string(lb) != "hello\n" {
		t.Fatalf("via-link=%q err=%v", lb, err)
	}
}

// TestTarUntar_UIDOffset restores a tree with the new deployment's id-map
// offset; existence is the portability guarantee (chown is best effort).
func TestTarUntar_UIDOffset(t *testing.T) {
	src := buildTree(t)
	var buf bytes.Buffer
	if err := TarVolume(context.Background(), src, &buf, TarOptions{}); err != nil {
		t.Fatalf("TarVolume: %v", err)
	}
	dst := t.TempDir()
	if err := UntarVolume(context.Background(), bytes.NewReader(buf.Bytes()), dst, UntarOptions{UIDOffset: 1000, GIDOffset: 0}); err != nil {
		t.Fatalf("UntarVolume: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "data", "hello.txt")); err != nil {
		t.Fatalf("file missing after offset untar: %v", err)
	}
}

// mkfifo attempts to create a named pipe in dir (unix only).
func mkfifo(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("cannot create fifo: %v", err)
	}
}

// TestTarExcludesPipes verifies non-regular entries (fifos) are skipped on
// tar and not restored.
func TestTarExcludesPipes(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, filepath.Join(src, "pipe"))
	var buf bytes.Buffer
	if err := TarVolume(context.Background(), src, &buf, TarOptions{}); err != nil {
		t.Fatalf("TarVolume: %v", err)
	}
	raw := mustDecompressZstd(t, buf.Bytes())
	tr := tar.NewReader(bytes.NewReader(raw))
	var sawPipe bool
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read: %v", err)
		}
		if hdr.Name == "pipe" {
			sawPipe = true
		}
	}
	if sawPipe {
		t.Fatalf("pipe must be excluded from the archive")
	}
}

// cleanSubtest sanitizes a path into a valid Go subtest name.
func cleanSubtest(s string) string {
	s = strings.ReplaceAll(s, "../../", "")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.TrimLeft(s, "._-")
	if s == "" {
		return "x"
	}
	return s
}

// craftedUnsafeTar builds a single-entry tar whose name escapes the root.
func craftedUnsafeTar(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: 3, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestUntar_RejectsUnsafePaths: absolute and ../-escaping entry names must
// be rejected, writing nothing outside the target.
func TestUntar_RejectsUnsafePaths(t *testing.T) {
	for _, bad := range []string{"../../etc/passwd", "/etc/passwd", "../../tmp/x"} {
		t.Run("unsafe_"+cleanSubtest(bad), func(t *testing.T) {
			crafted := craftedUnsafeTar(t, bad)
			dst := t.TempDir()
			if err := UntarVolume(context.Background(), bytes.NewReader(mustCompressZstd(t, crafted)), dst, UntarOptions{}); err == nil {
				t.Fatalf("untar of unsafe path %q must fail", bad)
			}
		})
	}
}

// TestUntar_RejectsHardlinkEscape crafts an archive with a hardlink whose
// target escapes the root, then verifies it is rejected.
func TestUntar_RejectsHardlinkEscape(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "in", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "out", Mode: 0o644, Typeflag: tar.TypeLink, Linkname: "../../shell", Size: 0}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := UntarVolume(context.Background(), bytes.NewReader(mustCompressZstd(t, buf.Bytes())), dst, UntarOptions{}); err == nil {
		t.Fatalf("hardlink escape must fail")
	}
}

// mustCompressZstd zstd-compresses raw tar bytes for UntarVolume.
func mustCompressZstd(t *testing.T, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := zstd.NewWriter(&out, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("zstd write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("zstd close: %v", err)
	}
	return out.Bytes()
}

// mustDecompressZstd decompresses zstd bytes to a raw tar.
func mustDecompressZstd(t *testing.T, z []byte) []byte {
	t.Helper()
	zr, err := zstd.NewReader(bytes.NewReader(z))
	if err != nil {
		t.Fatalf("zstd reader: %v", err)
	}
	defer zr.Close()
	var raw bytes.Buffer
	if _, err := raw.ReadFrom(zr); err != nil {
		t.Fatalf("zstd read: %v", err)
	}
	return raw.Bytes()
}

// TestTarUntar_KeepsSymlinksVerbatim: links that only resolve inside the
// container (absolute, or climbing out of the volume) are ordinary volume
// content and must come back exactly as they were.
func TestTarUntar_KeepsSymlinksVerbatim(t *testing.T) {
	links := map[string]string{
		"sh":            "/bin/busybox",
		"dangling":      "/no/such/file",
		"d/up":          "../sibling",
		"d/out":         "../../../etc/hostname",
		"etc-directory": "/etc",
	}
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := TarVolume(context.Background(), src, &buf, TarOptions{}); err != nil {
		t.Fatalf("TarVolume: %v", err)
	}
	dst := t.TempDir()
	if err := UntarVolume(context.Background(), &buf, dst, UntarOptions{}); err != nil {
		t.Fatalf("UntarVolume: %v", err)
	}
	for name, want := range links {
		if got, err := os.Readlink(filepath.Join(dst, name)); err != nil || got != want {
			t.Errorf("%s -> %q (%v), want %q", name, got, err, want)
		}
	}
}

// TestUntar_NeverWritesThroughSymlink: an archive that plants a link out of
// the volume and then addresses entries through it must fail and leave the
// outside untouched.
func TestUntar_NeverWritesThroughSymlink(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	rel, err := filepath.Rel(dst, outside)
	if err != nil {
		t.Fatal(err)
	}
	link := func(target string) tar.Header {
		return tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: target}
	}
	for name, hdrs := range map[string][]tar.Header{
		"file under absolute link":  {link(outside), {Name: "link/new", Mode: 0o644, Typeflag: tar.TypeReg}},
		"file under relative link":  {link(rel), {Name: "link/new", Mode: 0o644, Typeflag: tar.TypeReg}},
		"overwrite through link":    {link(victim), {Name: "link", Mode: 0o777, Typeflag: tar.TypeReg}},
		"directory under link":      {link(outside), {Name: "link/newdir", Mode: 0o755, Typeflag: tar.TypeDir}},
		"directory in place of it":  {link(outside), {Name: "link", Mode: 0o777, Typeflag: tar.TypeDir}},
		"hardlink from link":        {link(outside), {Name: "hard", Typeflag: tar.TypeLink, Linkname: "link/victim"}},
		"hardlink into link":        {{Name: "in", Mode: 0o644, Typeflag: tar.TypeReg}, link(outside), {Name: "link/new", Typeflag: tar.TypeLink, Linkname: "in"}},
		"symlink created under one": {link(outside), {Name: "link/new", Typeflag: tar.TypeSymlink, Linkname: "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for i := range hdrs {
				if err := tw.WriteHeader(&hdrs[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(dst, "link")); err != nil {
				t.Fatal(err)
			}
			_ = os.Remove(filepath.Join(dst, "in"))
			if err := UntarVolume(context.Background(), bytes.NewReader(mustCompressZstd(t, buf.Bytes())), dst, UntarOptions{}); err == nil {
				t.Error("extraction succeeded, want an error")
			}
			ents, err := os.ReadDir(outside)
			if err != nil || len(ents) != 1 {
				t.Errorf("outside dir changed: %v (%v)", ents, err)
			}
			after, err := os.Stat(victim)
			if err != nil || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
				t.Errorf("victim metadata changed: %v (%v)", after, err)
			}
			if b, _ := os.ReadFile(victim); string(b) != "original" {
				t.Errorf("victim content changed: %q", b)
			}
		})
	}
}
