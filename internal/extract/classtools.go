package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Some servers keep their own tool registry: a class derived from a Tool base is a tool, its
// apply method is the handler, and the server registers all of them with the SDK in one place.
// Which classes derive from Tool is only known once every file is read, so this records the
// candidates and the scanner decides.

var (
	pyMCPImportRe = regexp.MustCompile(`(?m)^[ \t]*(?:from|import)[ \t]+(?:mcp|fastmcp)\b`)
	pyClassHeadRe = regexp.MustCompile(`(?m)^([ \t]*)class[ \t]+([A-Za-z_]\w*)[ \t]*\(`)
	pyApplyRe     = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(apply)[ \t]*\(`)
)

func pyClassDecls(f *source.File) []source.ClassDecl {
	s, k := f.Code(), f.Skeleton()
	var out []source.ClassDecl
	for _, m := range pyClassHeadRe.FindAllStringSubmatchIndex(k, maxFuncs) {
		open := m[1] - 1
		close := source.MatchClose(s, open, source.Python)
		if close < 0 {
			continue
		}
		c := source.ClassDecl{Name: s[m[4]:m[5]]}
		for _, seg := range source.SplitArgs(s, open+1, close, source.Python) {
			base := seg.Text(s)
			if strings.Contains(base, "=") {
				continue // metaclass=...
			}
			base, _, _ = strings.Cut(base, "[") // Base[T]
			c.Bases = append(c.Bases, base[strings.LastIndexByte(base, '.')+1:])
		}
		c.Tool = pyClassTool(f, c.Name, f.LineAt(m[0]), source.Indent(s[m[2]:m[3]]))
		out = append(out, c)
	}
	return out
}

// pyClassTool builds the tool of the class declared at line, from its own apply method.
func pyClassTool(f *source.File, class string, line, indent int) *source.Tool {
	s := f.Code()
	end := line // last line of the class
	member := -1
	for n := line + 1; n <= len(f.Lines); n++ {
		l := f.Line(n)
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || t[0] == ')' {
			continue
		}
		i := source.Indent(l)
		if i <= indent {
			// The lines of a docstring may be written at any indentation: only code ends the
			// class. The skeleton blanks what is inside a string.
			sk := strings.TrimSpace(f.Skeleton()[f.LineStart(n):f.LineEnd(n)])
			if sk == "" || sk[0] != t[0] || t[0] == '"' || t[0] == '\'' {
				continue
			}
			break
		}
		if member < 0 {
			member = i
		}
		end = n
	}
	if end == line {
		return nil
	}
	from, to := f.LineStart(line+1), f.LineEnd(end)
	for _, loc := range pyApplyRe.FindAllStringSubmatchIndex(f.Skeleton()[from:to], -1) {
		for i := range loc {
			loc[i] += from
		}
		if source.Indent(s[loc[2]:loc[3]]) != member {
			continue // a function nested in a method
		}
		if strings.Contains(f.Line(f.LineAt(loc[4])-1), "abstractmethod") {
			return nil
		}
		fn, ok := pyFunction(f, loc)
		if !ok {
			return nil
		}
		t := &source.Tool{
			Name: toolClassName(class), Class: class, Description: fn.doc, DescriptionLine: fn.docLine,
			Params: fn.params, FixedParams: fn.fixed, ParamDescriptions: fn.paramDescs,
			Annotations: map[string]string{}, HintsElsewhere: true, Line: line,
		}
		if t.Description == "" {
			t.Description, t.DescriptionLine = pyDocstring(f, line+1)
		}
		f.SetBody(t, fn.bodyFrom, fn.bodyTo)
		return t
	}
	return nil
}

// toolClassName turns ReadFileTool into read_file.
func toolClassName(class string) string {
	name := strings.TrimSuffix(class, "Tool")
	if name == "" {
		name = class
	}
	var sb strings.Builder
	for i, r := range name {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				sb.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
