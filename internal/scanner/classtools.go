package scanner

import (
	"sort"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// toolBase is the class that makes its descendants tools in a server with its own registry.
const toolBase = "Tool"

// promoteClassTools adds to each file the classes of it that derive from Tool and have a
// handler, when the files belong to a project that uses an MCP SDK: without one they are some
// other agent framework's tools.
func promoteClassTools(files []*source.File) {
	usesMCP := false
	children := map[string][]string{} // base name -> classes declaring it
	for _, f := range files {
		usesMCP = usesMCP || f.UsesMCP
		for _, c := range f.Classes {
			for _, b := range c.Bases {
				children[b] = append(children[b], c.Name)
			}
		}
	}
	if !usesMCP {
		return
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
		added := false
		for _, c := range f.Classes {
			if c.Tool != nil && isTool[c.Name] {
				f.Tools = append(f.Tools, *c.Tool)
				added = true
			}
		}
		if added {
			sort.SliceStable(f.Tools, func(i, j int) bool { return f.Tools[i].Line < f.Tools[j].Line })
		}
	}
}
