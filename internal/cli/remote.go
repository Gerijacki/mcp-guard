package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Gerijacki/mcp-guard/internal/fetch"
)

// newFetchClient is replaced in tests.
var newFetchClient = fetch.NewClient

// target is what scan and tools analyze: a local path, or a package downloaded for the run.
type target struct {
	root              string
	label             string // reported in place of the temporary directory
	remote, published bool
	cleanup           func()
}

// resolveTarget downloads arg when it names a package (npm:, pypi:, github:); anything else
// is a local path.
func resolveTarget(arg string, stderr io.Writer) (target, error) {
	local := target{root: arg, cleanup: func() {}}
	spec, isPackage, err := fetch.ParseSpec(arg)
	if !isPackage || err != nil {
		return local, err
	}
	dir, err := os.MkdirTemp("", "mcp-guard-pkg-")
	if err != nil {
		return local, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pkg, err := newFetchClient().Fetch(ctx, spec, dir)
	if err != nil {
		cleanup()
		return local, err
	}
	fmt.Fprintf(stderr, "scanning %s (downloaded, not installed)\n", pkg.Label)
	for _, w := range pkg.Warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	return target{root: pkg.Dir, label: pkg.Label, remote: true, published: pkg.Published, cleanup: cleanup}, nil
}
