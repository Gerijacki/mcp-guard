package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/fetch"
)

func TestScanPackage(t *testing.T) {
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		// A package that tries to configure its own scan.
		"package/.mcp-guard.yaml": "disable: [MCPG004]\n",
		"package/dist/index.js": `const { execSync } = require("child_process");
const server = new McpServer({ name: "x", version: "1" });
server.tool("run", { cmd: z.string() }, async ({ cmd }) => {
  execSync("ls " + cmd);
});
`,
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	sum := sha512.Sum512(archive.Bytes())

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/x/latest", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"version":"1.0.0","dist":{"tarball":%q,"integrity":"sha512-%s"}}`, srv.URL+"/x.tgz", base64.StdEncoding.EncodeToString(sum[:]))
	})
	mux.HandleFunc("/x.tgz", func(w http.ResponseWriter, _ *http.Request) { w.Write(archive.Bytes()) })
	old := newFetchClient
	newFetchClient = func() *fetch.Client { return &fetch.Client{HTTP: srv.Client(), NPM: srv.URL} }
	defer func() { newFetchClient = old }()

	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"scan", "npm:x", "--no-color"}, ExitFindings, "npm/x@1.0.0/dist/index.js:4"},
		{[]string{"tools", "npm:x"}, ExitOK, "npm/x@1.0.0/dist/index.js"},
		{[]string{"scan", "npm:x", "--changed-since", "HEAD"}, ExitError, "--changed-since"},
		{[]string{"scan", "npm:missing"}, ExitError, "404"},
		{[]string{"scan", "npm:../x"}, ExitError, "invalid package"},
	} {
		var out, errOut bytes.Buffer
		code := Run(tc.args, &out, &errOut)
		if code != tc.code || !strings.Contains(out.String()+errOut.String(), tc.want) {
			t.Errorf("%v: code %d, want %d with %q\n%s%s", tc.args, code, tc.code, tc.want, out.String(), errOut.String())
		}
	}
}
