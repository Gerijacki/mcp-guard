package scanner

import (
	"path"
	"slices"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// The files followed from one file, at most.
const (
	maxImportDepth = 3
	maxImported    = 50
)

// tsAssets are imports that are not code, so there is nothing to read in them.
var tsAssets = map[string]bool{".json": true, ".css": true, ".scss": true, ".svg": true, ".png": true, ".md": true, ".txt": true, ".html": true, ".wasm": true}

// imports returns the project files f imports, directly or not. complete is false when one of
// its local imports was not scanned.
func (ix *index) imports(f *source.File) (files []*source.File, complete bool) {
	complete = true
	seen := map[*source.File]bool{f: true}
	frontier := []*source.File{f}
	for depth := 0; depth < maxImportDepth && len(frontier) > 0; depth++ {
		var next []*source.File
		for _, from := range frontier {
			for _, im := range source.Imports(from) {
				found := ix.imported(from, im)
				if len(found) == 0 && im.Local && (from.Language != source.TypeScript || !tsAssets[path.Ext(im.Module)]) {
					complete = false
				}
				for _, g := range found {
					if !seen[g] && len(files) < maxImported {
						seen[g] = true
						files = append(files, g)
						next = append(next, g)
					}
				}
			}
		}
		frontier = next
	}
	return files, complete
}

// imported returns the scanned files one import statement of from can mean.
func (ix *index) imported(from *source.File, im source.Import) []*source.File {
	if from.Language == source.TypeScript {
		if !strings.HasPrefix(im.Module, ".") {
			return nil // a package, or an alias only the build configuration resolves
		}
		target := path.Join(path.Dir(from.Path), im.Module)
		if ext := path.Ext(target); slices.Contains([]string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}, ext) {
			target = strings.TrimSuffix(target, ext)
		}
		for _, s := range []string{target, target + "/index"} {
			if g := ix.byStem[s]; g != nil {
				return []*source.File{g}
			}
		}
		return nil
	}
	name := strings.TrimLeft(im.Module, ".")
	base := strings.ReplaceAll(name, ".", "/")
	if dots := len(im.Module) - len(name); dots > 0 {
		dir := path.Dir(from.Path)
		for range dots - 1 {
			dir = path.Dir(dir)
		}
		base = path.Join(dir, base)
	}
	var out []*source.File
	// "from package import module" names files; "from module import name" names one.
	for _, n := range append([]string{""}, im.Names...) {
		target := path.Join(base, n)
		if strings.HasPrefix(im.Module, ".") {
			if g := ix.pyByStem[target]; g != nil {
				out = append(out, g)
			}
			continue
		}
		for _, g := range ix.pySuffix[path.Base(target)] {
			if s := stem(g); s == target || strings.HasSuffix(s, "/"+target) {
				out = append(out, g)
			}
		}
	}
	return out
}
