package fetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// maxDepth bounds how deeply a file may be nested.
const maxDepth = 64

// The scanner must see what an installer would write. Every entry that carries content is
// extracted, two different contents for one path are an error rather than a silent choice,
// and whatever is skipped or renamed is reported.

// sink writes archive entries under root, enforcing the limits.
type sink struct {
	ctx     context.Context
	root    string
	limits  Limits
	entries int // entries read plus directories created
	written int64
	dirs    map[string]bool
	links   int
	renamed int
}

// count charges n entries against the limit and stops a cancelled fetch.
func (s *sink) count(n int) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.entries += n; s.entries > s.limits.Files {
		return fmt.Errorf("archive holds more than %d entries", s.limits.Files)
	}
	return nil
}

// Characters and device names that Linux accepts in file names and Windows does not.
var (
	unportableRe = regexp.MustCompile(`[\x00-\x1f<>:"|?*\\]`)
	deviceRe     = regexp.MustCompile(`(?i)^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])[ ]*(?:\.|$)`)
)

// localName turns an entry name into a relative path that is valid on every platform, so that
// results do not depend on where the scan runs. strip drops the wrapping directory of a
// tarball (package/, name-1.0/, repo-sha/), as installers do whatever it is called.
func (s *sink) localName(name string, strip bool) (string, error) {
	parts := strings.Split(name, "/")
	if strings.HasPrefix(name, "/") || slices.Contains(parts, "..") {
		return "", fmt.Errorf("unsafe path in archive: %q", name)
	}
	parts = strings.Split(path.Clean(name), "/")
	if strip && len(parts) > 1 {
		parts = parts[1:]
	}
	if len(parts) > maxDepth {
		return "", fmt.Errorf("path in archive is more than %d directories deep", maxDepth)
	}
	renamed := false
	for i, p := range parts {
		clean := unportableRe.ReplaceAllStringFunc(p, func(c string) string { return fmt.Sprintf("%%%02X", c[0]) })
		if deviceRe.MatchString(clean) {
			clean = "_" + clean
		}
		renamed = renamed || clean != p
		parts[i] = clean
	}
	if renamed {
		s.renamed++
	}
	local := filepath.Join(parts...)
	if !filepath.IsLocal(local) {
		return "", fmt.Errorf("unsafe path in archive: %q", name)
	}
	return local, nil
}

// file creates one regular file. The declared sizes of an archive are not trusted: the limit
// applies to the bytes actually unpacked.
func (s *sink) file(name string, strip bool, r io.Reader) error {
	local, err := s.localName(name, strip)
	if err != nil {
		return err
	}
	for dir := filepath.Dir(local); dir != "." && !s.dirs[dir]; dir = filepath.Dir(dir) {
		if s.dirs == nil {
			s.dirs = map[string]bool{}
		}
		s.dirs[dir] = true
		if err := s.count(1); err != nil {
			return err
		}
	}
	target := filepath.Join(s.root, local)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return s.sameAs(target, name, r)
	}
	if err != nil {
		return err
	}
	defer out.Close()
	n, err := io.Copy(out, io.LimitReader(r, s.limits.Unpacked-s.written+1))
	if err != nil {
		return err
	}
	if s.written += n; s.written > s.limits.Unpacked {
		return fmt.Errorf("archive is larger than %d bytes unpacked", s.limits.Unpacked)
	}
	return out.Close()
}

// sameAs accepts a second entry for an existing path only if its content is identical.
// Installers keep the last one (and file systems disagree on which names are the same), so
// choosing here could mean scanning code that never runs.
func (s *sink) sameAs(target, name string, r io.Reader) error {
	old, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	content, err := io.ReadAll(io.LimitReader(r, int64(len(old))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(old, content) {
		return fmt.Errorf("archive holds two different files for %q: what gets installed cannot be told", name)
	}
	return nil
}

func (s *sink) warnings() []string {
	var out []string
	if s.links > 0 {
		out = append(out, fmt.Sprintf("%d symbolic or hard links in the archive were not followed", s.links))
	}
	if s.renamed > 0 {
		out = append(out, fmt.Sprintf("%d files were renamed because their names are not valid on every system", s.renamed))
	}
	return out
}

// streamReader bounds the decompressed stream, including the headers and padding that never
// become files, and makes a cancelled context stop the read.
type streamReader struct {
	ctx  context.Context
	r    io.Reader
	left int64
}

func (r *streamReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.r.Read(p)
	if r.left -= int64(n); r.left < 0 {
		return n, errors.New("archive is too large unpacked")
	}
	return n, err
}

// untar unpacks a .tar.gz.
func untar(file string, s *sink) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	overhead := 2048*int64(s.limits.Files) + 1<<20
	tr := tar.NewReader(&streamReader{ctx: s.ctx, r: gz, left: s.limits.Unpacked + overhead})
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.count(1); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			s.links++
		case tar.TypeDir, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader:
			// Nothing to scan.
		default: // some installers write unknown types as regular files
			if strings.HasSuffix(h.Name, "/") {
				continue
			}
			if err := s.file(h.Name, true, tr); err != nil {
				return err
			}
		}
	}
}

// unzip unpacks a wheel. pip writes every entry that is not a directory as an ordinary file,
// whatever its mode bits say.
func unzip(file string, s *sink) error {
	zr, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, e := range zr.File {
		if err := s.count(1); err != nil {
			return err
		}
		if strings.HasSuffix(e.Name, "/") {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return err
		}
		err = s.file(e.Name, false, r)
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
