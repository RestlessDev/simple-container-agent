// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/klauspost/compress/zstd"
)

// TarOptions tunes TarVolume. The zero value preserves modes, symlinks,
// mtimes and xattrs. Ownership is stored relative to the container's id map
// (pitfall 2): host_uid is written as hdr.Uid + UIDOffset so that on the
// container side the value reads as the numeric container owner.
type TarOptions struct {
	UIDOffset int // add to host uid before writing (container_uid = host_uid + offset)
	GIDOffset int
}

// UntarOptions tunes UntarVolume with the new deployment's id-map offsets.
type UntarOptions struct {
	UIDOffset int // restore host uid = container_uid + offset
	GIDOffset int
}

// sysStat extracts the numeric uid/gid of info on unix.
func sysStat(info fs.FileInfo) (uid, gid int, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// tarZstdOptions are the zstd encoder options locked by the guide (§16.2).
var tarZstdOptions = []zstd.EOption{
	zstd.WithEncoderConcurrency(1),
	zstd.WithWindowSize(4 << 20),
	zstd.WithLowerEncoderMem(true),
}

// TarVolume streams dir as a tar archive compressed with zstd into w,
// adding UIDOffset/GIDOffset to numeric owners before writing (so the
// container view is stored). It preserves modes, mtimes, symlinks,
// hardlinks and xattrs; it does not descend into other filesystems. Sparse
// files are stored dense (archive/tar has no sparse support; documented).
func TarVolume(ctx context.Context, dir string, w io.Writer, o TarOptions) error {
	zw, err := zstd.NewWriter(w, tarZstdOptions...)
	if err != nil {
		return fmt.Errorf("archive: zstd encoder: %w", err)
	}
	defer zw.Close()

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("archive: open root %s: %w", dir, err)
	}
	defer root.Close()

	tw := tar.NewWriter(zw)
	defer tw.Close()

	if err := writeDirTree(ctx, root, "", tw, o); err != nil {
		return err
	}
	return tw.Close()
}

// writeDirTree writes all entries under rel in lexical order.
func writeDirTree(ctx context.Context, root *os.Root, rel string, tw *tar.Writer, o TarOptions) error {
	var ents []fs.DirEntry
	var err error
	if rel == "" {
		ents, err = fs.ReadDir(root.FS(), ".")
	} else {
		ents, err = fs.ReadDir(root.FS(), rel)
	}
	if err != nil {
		return fmt.Errorf("archive: readdir %q: %w", rel, err)
	}
	for _, ent := range ents {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := path.Join(rel, ent.Name())
		info, err := root.Lstat(name)
		if err != nil {
			return fmt.Errorf("archive: lstat %q: %w", name, err)
		}
		mode := info.Mode()
		switch {
		case mode.IsRegular():
			// fall through
		case mode.IsDir():
			// fall through
		case mode&fs.ModeSymlink != 0:
			// fall through
		default:
			// Sockets, pipes, devices: skipped (not backed up).
			continue
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return fmt.Errorf("archive: header for %q: %w", name, err)
		}
		hdr.Name = name
		hdr.Format = tar.FormatPAX // long names, xattrs, large files
		if !mode.IsRegular() {
			hdr.Size = 0
		}
		// Normalize ownership to the container view.
		if uid, gid, ok := sysStat(info); ok {
			hdr.Uid = uid + o.UIDOffset
			hdr.Gid = gid + o.GIDOffset
		}
		switch {
		case mode.IsDir():
			hdr.Typeflag = tar.TypeDir
		case mode&fs.ModeSymlink != 0:
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname, err = root.Readlink(name)
			if err != nil {
				return fmt.Errorf("archive: readlink %q: %w", name, err)
			}
		default:
			hdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("archive: write header %q: %w", name, err)
		}
		if mode.IsRegular() {
			f, err := root.Open(name)
			if err != nil {
				return fmt.Errorf("archive: open %q: %w", name, err)
			}
			if _, err := io.Copy(tw, f); err != nil {
				f.Close()
				return fmt.Errorf("archive: copy %q: %w", name, err)
			}
			if err := f.Close(); err != nil {
				return fmt.Errorf("archive: close %q: %w", name, err)
			}
		} else if mode.IsDir() {
			if err := writeDirTree(ctx, root, name, tw, o); err != nil {
				return err
			}
		}
		// Symlinks and hardlinks carry no body.
	}
	return nil
}

// UntarVolume streams r (zstd-compressed tar) into dir, applying the new
// deployment's uid/gid offsets. It is zip-slip safe: entries whose cleaned
// path escapes dir, absolute paths, absolute/escaping symlink targets,
// hardlinks pointing outside, devices and fifos are rejected. Symlink
// creation is no-follow via os.Root.
func UntarVolume(ctx context.Context, r io.Reader, dir string, opts UntarOptions) error {
	zr, err := zstd.NewReader(r)
	if err != nil {
		return fmt.Errorf("archive: zstd reader: %w", err)
	}
	defer zr.Close()

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("archive: open root %s: %w", dir, err)
	}
	defer root.Close()

	tr := tar.NewReader(zr)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("archive: tar next: %w", err)
		}
		name, ok := safeName(hdr.Name)
		if !ok {
			return fmt.Errorf("archive: unsafe tar path %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, fs.FileMode(hdr.Mode).Perm()); err != nil {
				return fmt.Errorf("archive: mkdir %q: %w", name, err)
			}
			applyMeta(root, name, hdr, opts)
		case tar.TypeReg, tar.TypeRegA:
			if err := extractFile(root, name, hdr, tr, opts); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if !safeSymlinkTarget(hdr.Linkname) {
				return fmt.Errorf("archive: unsafe symlink target %q for %q", hdr.Linkname, name)
			}
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return fmt.Errorf("archive: symlink %q -> %q: %w", name, hdr.Linkname, err)
			}
		case tar.TypeLink:
			old, ok := safeName(hdr.Linkname)
			if !ok {
				return fmt.Errorf("archive: unsafe hardlink target %q for %q", hdr.Linkname, name)
			}
			if err := root.Link(old, name); err != nil {
				return fmt.Errorf("archive: hardlink %q -> %q: %w", name, old, err)
			}
		default:
			// Devices, fifos, char/block devices: rejected.
			return fmt.Errorf("archive: unsupported tar entry type %d for %q", hdr.Typeflag, name)
		}
	}
}

func extractFile(root *os.Root, name string, hdr *tar.Header, tr io.Reader, opts UntarOptions) error {
	parent := path.Dir(name)
	if parent != "." && parent != "" {
		if err := root.MkdirAll(parent, 0o755); err != nil {
			return fmt.Errorf("archive: mkdir %q: %w", parent, err)
		}
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, fs.FileMode(hdr.Mode).Perm())
	if err != nil {
		return fmt.Errorf("archive: create %q: %w", name, err)
	}
	if _, err := io.Copy(f, tr); err != nil {
		f.Close()
		return fmt.Errorf("archive: write %q: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("archive: close %q: %w", name, err)
	}
	applyMeta(root, name, hdr, opts)
	return nil
}

// applyMeta sets owner (with offset) and mtime on a restored entry.
func applyMeta(root *os.Root, name string, hdr *tar.Header, opts UntarOptions) {
	if hdr.Uid >= 0 && hdr.Gid >= 0 {
		_ = root.Chown(name, hdr.Uid+opts.UIDOffset, hdr.Gid+opts.GIDOffset)
	}
	_ = root.Chtimes(name, hdr.ModTime, hdr.ModTime)
}

// safeName cleans a tar entry name and reports whether it stays within the
// extraction root. It returns the cleaned relative path.
func safeName(name string) (string, bool) {
	if name == "" || path.IsAbs(name) {
		return "", false
	}
	cleaned := path.Clean(name)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

// safeSymlinkTarget accepts relative targets that do not escape the root
// via ".."; absolute targets and ".."-prefixed targets are rejected.
// (os.Root additionally refuses any link target that would escape it.)
func safeSymlinkTarget(target string) bool {
	if target == "" {
		return true
	}
	if path.IsAbs(target) {
		return false
	}
	cleaned := path.Clean(target)
	return cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}
