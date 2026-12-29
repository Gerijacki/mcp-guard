package scanner

import (
	"sort"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// toolBase is the class that makes its descendants tools in a server with its own registry.
const toolBase = "Tool"

// promoteTools adds to each file the tools it only holds in a project that uses an MCP SDK in
// the same language: the classes of an own registry that derive from Tool and have a handler,
// and the modules of a tools folder that export one. Without the SDK they are some other
// framework's.
func promoteTools(files []*source.File) {
	usesMCP := map[source.Language]bool{}
	children := map[string][]string{} // base name -> classes declaring it
	for _, f := range files {
		if f.UsesMCP {
			usesMCP[f.Language] = true
		}
		for _, c := range f.Classes {
			for _, b := range c.Bases {
				children[b] = append(children[b], c.Name)
			}
		}
	}
	isTool := map[string]bool{}
	for queue := []string{toolBase}; len(queue) > 0; queue = queue[1:] {
		for _, name := range children[queue[0]] {
			if !isTool[name] {
				isTool[name] = true
				queue = append(queue, name)
			}
		}
	}
	for _, f := range files {
		if !usesMCP[f.Language] {
			continue
		}
		var found []source.Tool
		for _, c := range f.Classes {
			if c.Tool != nil && isTool[c.Name] {
				found = append(found, *c.Tool)
			}
		}
		// A module that also registers a tool itself is already covered.
		if f.ModuleTool != nil && len(f.Tools) == 0 {
			found = append(found, *f.ModuleTool)
		}
		if len(found) > 0 {
			f.Tools = append(f.Tools, found...)
			sort.SliceStable(f.Tools, func(i, j int) bool { return f.Tools[i].Line < f.Tools[j].Line })
		}
	}
}
