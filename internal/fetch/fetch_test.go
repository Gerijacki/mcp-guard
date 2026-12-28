package fetch

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body string
	link       bool
	typeflag   byte        // tar only; 0 means a regular file
	mode       fs.FileMode // zip only
	comment    string      // PAX record of a global header
}

func tgz(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.typeflag != 0 {
			h.Typeflag = e.typeflag
		}
		if e.comment != "" {
			h = &tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": e.comment}}
		}
		if e.link {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, e.body, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if !e.link && e.comment == "" {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func zipped(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body))
	}
	zw.Close()
	return buf.Bytes()
}

func integrity(b []byte) string {
	sum := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// registry serves one npm package, one PyPI project and one GitHub repository.
func registry(t *testing.T, npmArchive []byte, npmIntegrity string, wheel []byte, gh []byte) *Client {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/@acme/server/latest", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"version":"1.2.3","dist":{"tarball":%q,"integrity":%q}}`, srv.URL+"/a.tgz", npmIntegrity)
	})
	mux.HandleFunc("/a.tgz", func(w http.ResponseWriter, _ *http.Request) { w.Write(npmArchive) })
	sum := sha256.Sum256(wheel)
	mux.HandleFunc("/pypi/acme/2.0/json", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"info":{"version":"2.0"},"urls":[{"packagetype":"bdist_wheel","filename":"acme-2.0-py3-none-any.whl","url":%q,"digests":{"sha256":%q}}]}`,
			srv.URL+"/a.whl", hex.EncodeToString(sum[:]))
	})
	mux.HandleFunc("/a.whl", func(w http.ResponseWriter, _ *http.Request) { w.Write(wheel) })
	mux.HandleFunc("/acme/repo/tar.gz/v1", func(w http.ResponseWriter, _ *http.Request) { w.Write(gh) })
	return &Client{HTTP: srv.Client(), NPM: srv.URL, PyPI: srv.URL, GitHub: srv.URL}
}

func mustSpec(t *testing.T, s string) Spec {
	t.Helper()
	spec, ok, err := ParseSpec(s)
	if !ok || err != nil {
		t.Fatalf("ParseSpec(%q) = %v, %v", s, ok, err)
	}
	return spec
}

func read(t *testing.T, path ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSpec(t *testing.T) {
	for in, want := range map[string]Spec{
		"npm:left-pad":               {Kind: "npm", Name: "left-pad"},
		"npm:@acme/server@1.2.3":     {Kind: "npm", Name: "@acme/server", Version: "1.2.3"},
		"pypi:mcp-server-git==1.0":   {Kind: "pypi", Name: "mcp-server-git", Version: "1.0"},
		"github:owner/repo@feat/x-1": {Kind: "github", Name: "owner/repo", Version: "feat/x-1"},
	} {
		if got := mustSpec(t, in); got != want {
			t.Errorf("ParseSpec(%q) = %+v, want %+v", in, got, want)
		}
	}
	for _, bad := range []string{"npm:", "npm:../x", "npm:a b", "npm:a@../../b", "pypi:a/b", "github:owner", "github:owner/repo/extra", "github:o/r@..", "github:../r", "npm:a?x=1",
		"npm:pkg@", "npm:@acme/server@", "pypi:pkg==", "pypi:pkg@", "github:o/r@"} {
		if _, ok, err := ParseSpec(bad); !ok || err == nil {
			t.Errorf("ParseSpec(%q) must be recognized and rejected, got ok=%v err=%v", bad, ok, err)
		}
	}
	for _, local := range []string{".", "./server", `C:\code\server`, "server.py"} {
		if _, ok, _ := ParseSpec(local); ok {
			t.Errorf("ParseSpec(%q) is a local path", local)
		}
	}
}

func TestFetch(t *testing.T) {
	pkg := tgz(t, entry{name: "package/dist/index.js", body: "js"}, entry{name: "package/evil", body: "/etc/passwd", link: true})
	wheel := zipped(t, entry{name: "acme/server.py", body: "py"}, entry{name: "acme-2.0.dist-info/METADATA", body: "m"})
	gh := tgz(t, entry{name: "repo-abc/main.go", body: "go"})
	c := registry(t, pkg, integrity(pkg), wheel, gh)

	for _, tc := range []struct{ spec, label, file, body string }{
		{"npm:@acme/server", "npm/@acme/server@1.2.3", "dist/index.js", "js"},
		{"pypi:acme==2.0", "pypi/acme@2.0", "acme/server.py", "py"},
		{"github:acme/repo@v1", "github/acme/repo@v1", "main.go", "go"},
	} {
		dest := t.TempDir()
		got, err := c.Fetch(context.Background(), mustSpec(t, tc.spec), dest)
		if err != nil {
			t.Fatalf("%s: %v", tc.spec, err)
		}
		if got.Label != tc.label || read(t, got.Dir, tc.file) != tc.body {
			t.Errorf("%s: label %q, dir %q", tc.spec, got.Label, got.Dir)
		}
		if _, err := os.Lstat(filepath.Join(got.Dir, "evil")); err == nil {
			t.Errorf("%s: a symbolic link was created", tc.spec)
		}
	}
}

func TestFetchRejectsWrongHash(t *testing.T) {
	pkg := tgz(t, entry{name: "package/a.js", body: "x"})
	c := registry(t, pkg, integrity([]byte("something else")), nil, nil)
	_, err := c.Fetch(context.Background(), mustSpec(t, "npm:@acme/server"), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("err = %v, want an integrity error", err)
	}
}

func TestFetchRejectsHostileArchives(t *testing.T) {
	for name, tc := range map[string]struct {
		entries []entry
		limits  Limits
		want    string
	}{
		"parent directory":   {entries: []entry{{name: "package/../../escaped", body: "x"}}, want: "unsafe path"},
		"absolute path":      {entries: []entry{{name: "/escaped", body: "x"}}, want: "unsafe path"},
		"too many files":     {entries: []entry{{name: "package/a", body: "x"}, {name: "package/b", body: "x"}}, limits: Limits{Files: 1}, want: "entries"},
		"too large unpacked": {entries: []entry{{name: "package/a", body: strings.Repeat("x", 4096)}}, limits: Limits{Unpacked: 1024}, want: "unpacked"},
		"download too large": {entries: []entry{{name: "package/a", body: "x"}}, limits: Limits{Download: 8}, want: "download"},
	} {
		pkg := tgz(t, tc.entries...)
		c := registry(t, pkg, integrity(pkg), nil, nil)
		c.Limits = tc.limits
		dest := t.TempDir()
		_, err := c.Fetch(context.Background(), mustSpec(t, "npm:@acme/server"), dest)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "escaped")); err == nil {
			t.Errorf("%s: wrote outside the destination", name)
		}
	}
}

func TestFetchMissing(t *testing.T) {
	c := registry(t, nil, "", nil, nil)
	_, err := c.Fetch(context.Background(), mustSpec(t, "npm:nope"), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v, want the HTTP status", err)
	}
}

func fetchNPM(t *testing.T, limits Limits, entries ...entry) (Package, error) {
	t.Helper()
	pkg := tgz(t, entries...)
	c := registry(t, pkg, integrity(pkg), nil, nil)
	c.Limits = limits
	return c.Fetch(context.Background(), mustSpec(t, "npm:@acme/server"), t.TempDir())
}

// Two entries for one path: an installer keeps the last one, so scanning only the first
// would vet code that is never run.
func TestFetchRejectsConflictingEntries(t *testing.T) {
	for _, second := range []string{"package/index.js", "package/./index.js", "other/index.js"} {
		_, err := fetchNPM(t, Limits{}, entry{name: "package/index.js", body: "clean"}, entry{name: second, body: "evil"})
		if err == nil || !strings.Contains(err.Error(), "two different files") {
			t.Errorf("%s: err = %v, want a conflict", second, err)
		}
	}
	got, err := fetchNPM(t, Limits{}, entry{name: "package/a.js", body: "same"}, entry{name: "package/a.js", body: "same"})
	if err != nil || read(t, got.Dir, "a.js") != "same" {
		t.Fatalf("identical duplicates are harmless: %v", err)
	}
}

// Installers write these as ordinary files, so they must be scanned.
func TestFetchExtractsUnusualFileTypes(t *testing.T) {
	got, err := fetchNPM(t, Limits{}, entry{name: "package/cont.js", body: "c", typeflag: tar.TypeCont},
		entry{name: "package/unknown.js", body: "u", typeflag: 'Z'},
		entry{name: "package/link.js", body: "cont.js", link: true})
	if err != nil {
		t.Fatal(err)
	}
	if read(t, got.Dir, "cont.js") != "c" || read(t, got.Dir, "unknown.js") != "u" {
		t.Error("special regular files were not extracted")
	}
	if !strings.Contains(strings.Join(got.Warnings, "\n"), "link") {
		t.Errorf("warnings = %q, want the skipped link", got.Warnings)
	}

	wheel := zipped(t, entry{name: "acme/fifo.py", body: "f", mode: fs.ModeNamedPipe | 0o644},
		entry{name: "acme/sym.py", body: "s", mode: fs.ModeSymlink | 0o644})
	c := registry(t, nil, "", wheel, nil)
	got, err = c.Fetch(context.Background(), mustSpec(t, "pypi:acme==2.0"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if read(t, got.Dir, "acme/fifo.py") != "f" || read(t, got.Dir, "acme/sym.py") != "s" {
		t.Error("wheel entries with unusual mode bits were not extracted")
	}
}

func TestFetchBoundsArchiveWork(t *testing.T) {
	deep := "package/" + strings.Repeat("d/", 80) + "a.js"
	many := []entry{}
	for i := 0; i < 20; i++ {
		many = append(many, entry{name: fmt.Sprintf("package/link%d", i), body: "x", link: true})
	}
	for name, tc := range map[string]struct {
		entries []entry
		limits  Limits
		want    string
	}{
		"deep path":       {entries: []entry{{name: deep, body: "x"}}, want: "deep"},
		"skipped entries": {entries: many, limits: Limits{Files: 5}, want: "entries"},
		"directories":     {entries: []entry{{name: "package/a/b/c/d/e/f/g.js", body: "x"}}, limits: Limits{Files: 3}, want: "entries"},
		"headers only": {entries: []entry{{comment: strings.Repeat("0", 900<<10)}, {comment: strings.Repeat("0", 900<<10)}},
			limits: Limits{Unpacked: 1024, Files: 10}, want: "unpacked"},
	} {
		if _, err := fetchNPM(t, tc.limits, tc.entries...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestUnpackStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "a.tgz")
	if err := os.WriteFile(path, tgz(t, entry{name: "package/a", body: "x"}), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &sink{ctx: ctx, root: t.TempDir(), limits: defaultLimits}
	if err := untar(path, s); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want cancellation", err)
	}
}

// Names that are fine on Linux but not on Windows must neither abort the scan nor vanish.
func TestFetchRenamesUnportableNames(t *testing.T) {
	got, err := fetchNPM(t, Limits{}, entry{name: "package/what?.js", body: "q"}, entry{name: "package/aux.py", body: "a"},
		entry{name: "package/a:b.js", body: "c"})
	if err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{"what%3F.js": "q", "_aux.py": "a", "a%3Ab.js": "c"} {
		if read(t, got.Dir, file) != body {
			t.Errorf("%s: wrong content", file)
		}
	}
	if len(got.Warnings) == 0 {
		t.Error("renamed files must be reported")
	}
}

func TestPyPIReportsWhichFileWasScanned(t *testing.T) {
	wheel := zipped(t, entry{name: "acme/server.py", body: "py"})
	sum := sha256.Sum256(wheel)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/pypi/acme/json", func(w http.ResponseWriter, _ *http.Request) {
		one := `{"packagetype":"bdist_wheel","filename":"acme-1-cp312-%s.whl","url":%q,"digests":{"sha256":%q}}`
		url, digest := srv.URL+"/a.whl", hex.EncodeToString(sum[:])
		fmt.Fprintf(w, `{"info":{"version":"1"},"urls":[`+one+`,`+one+`]}`, "macosx", url, digest, "manylinux", url, digest)
	})
	mux.HandleFunc("/a.whl", func(w http.ResponseWriter, _ *http.Request) { w.Write(wheel) })
	c := &Client{HTTP: srv.Client(), PyPI: srv.URL}
	got, err := c.Fetch(context.Background(), mustSpec(t, "pypi:acme"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(got.Warnings, "\n")
	if !strings.Contains(w, "acme-1-cp312-macosx.whl") || !strings.Contains(w, "(1)") {
		t.Errorf("warnings = %q, want the scanned file and the unscanned count", got.Warnings)
	}
}
