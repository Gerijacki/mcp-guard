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
	"fmt"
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
}

func tgz(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		if e.link {
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, e.body, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if !e.link {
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
		w, err := zw.Create(e.name)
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
	for _, bad := range []string{"npm:", "npm:../x", "npm:a b", "npm:a@../../b", "pypi:a/b", "github:owner", "github:owner/repo/extra", "github:o/r@..", "github:../r", "npm:a?x=1"} {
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
		"too many files":     {entries: []entry{{name: "package/a", body: "x"}, {name: "package/b", body: "x"}}, limits: Limits{Files: 1}, want: "files"},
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
