package fetch

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// sink writes archive entries under root, enforcing the limits.
type sink struct {
	root    string
	limits  Limits
	files   int
	written int64
}

// file creates one regular file. The declared sizes of an archive are not trusted: the limit
// applies to the bytes actually unpacked.
func (s *sink) file(name string, r io.Reader) error {
	// IsLocal rejects "..", absolute paths, drive letters and Windows device names.
	local := filepath.FromSlash(strings.TrimPrefix(name, "./"))
	if !filepath.IsLocal(local) {
		return fmt.Errorf("unsafe path in archive: %q", name)
	}
	if s.files++; s.files > s.limits.Files {
		return fmt.Errorf("archive holds more than %d files", s.limits.Files)
	}
	path := filepath.Join(s.root, local)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil // a duplicate entry, or two names that differ only in case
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

// untar unpacks a .tar.gz. Links and special files are skipped, never created.
func untar(path string, s *sink) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if err := s.file(h.Name, tr); err != nil {
			return err
		}
	}
}

// unzip unpacks a wheel.
func unzip(path string, s *sink) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, e := range zr.File {
		if !e.Mode().IsRegular() {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return err
		}
		err = s.file(e.Name, r)
		r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
