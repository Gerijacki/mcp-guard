package scanner

import (
	"os"
	"path"
	"path/filepath"
	"regexp"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

var moduleLineRe = regexp.MustCompile(`(?m)^module[ \t]+"?([^\s"]+)`)

// goImportPaths returns the import path of each directory holding Go files, taken from the
// nearest go.mod at or above it. A directory outside any module is left out.
func goImportPaths(files []*source.File) map[string]string {
	out := map[string]string{}
	modules := map[string]string{} // absolute directory -> module path of its go.mod, "" without one
	for _, f := range files {
		dir := path.Dir(f.Path)
		if _, done := out[dir]; done || f.Language != source.Go {
			continue
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		for root := abs; ; root = filepath.Dir(root) {
			module, read := modules[root]
			if !read {
				if b, err := os.ReadFile(filepath.Join(root, "go.mod")); err == nil {
					if m := moduleLineRe.FindSubmatch(b); m != nil {
						module = string(m[1])
					}
				}
				modules[root] = module
			}
			if module != "" {
				if rel, err := filepath.Rel(root, abs); err == nil {
					out[dir] = path.Join(module, filepath.ToSlash(rel))
				}
				break
			}
			if root == filepath.Dir(root) {
				break
			}
		}
	}
	return out
}
