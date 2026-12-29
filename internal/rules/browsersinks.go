package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Browser automation libraries (Playwright, Puppeteer, rod) read the file a page uploads and
// write the PDF or screenshot it produces.

var (
	uploadSinks = compileByLang(map[source.Language]string{
		source.Python:     `\.set_input_files\s*\(`,
		source.TypeScript: `\.setInputFiles\s*\(`,
		source.Go:         `\.SetFiles\s*\(`,
	})
	renderSinkRe = regexp.MustCompile(`\.(?:pdf|screenshot)\s*\(`)
	// path=x
	pathKeywordRe = regexp.MustCompile(`^\s*path\s*=\s*`)
)

// pathOption returns the value of the path option in an argument, or "".
func pathOption(arg string, lang source.Language) string {
	arg = strings.TrimSpace(arg)
	if lang == source.Python {
		if loc := pathKeywordRe.FindStringIndex(arg); loc != nil {
			return arg[loc[1]:]
		}
		return ""
	}
	if !strings.HasPrefix(arg, "{") {
		return ""
	}
	end := source.MatchClose(arg, 0, lang)
	if end < 0 {
		return ""
	}
	for _, seg := range source.SplitArgs(arg, 1, end, lang) {
		name, value, ok := strings.Cut(seg.Text(arg), ":")
		if strings.TrimSpace(name) == "path" {
			if !ok {
				return "path" // shorthand
			}
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// browserPaths finds the local paths that browser calls in a handler read and write.
type browserPaths struct {
	lang source.Language
	// options holds the objects built with a model-controlled path: const o = { path: p }.
	options map[string]string
}

// remember records an assignment of an options object.
func (b *browserPaths) remember(stmt string, taint *taintSet) {
	a, ok := parseAssign(stmt)
	if !ok || len(a.ids) != 1 || b.lang != source.TypeScript {
		return
	}
	if p := pathOption(a.rhs, b.lang); p != "" && taint.find(p) != "" && !pathSanitizeRe.MatchString(p) {
		b.options[a.ids[0]] = p
	} else if a.overwrite {
		delete(b.options, a.ids[0])
	}
}

// in returns the path arguments of the browser calls in stmt.
func (b *browserPaths) in(stmt string) (reads, writes []string) {
	if re := uploadSinks[b.lang]; re != nil {
		if loc := re.FindStringIndex(stmt); loc != nil {
			args := callArgs(stmt, loc[1]-1, b.lang)
			// page.setInputFiles(selector, files) and locator.setInputFiles(files, options)
			i := 0
			if len(args) > 1 && !strings.HasPrefix(strings.TrimSpace(args[1]), "{") {
				i = 1
			}
			// An object gives the contents inline.
			if i < len(args) && !strings.HasPrefix(strings.TrimSpace(args[i]), "{") {
				reads = append(reads, args[i])
			}
		}
	}
	if loc := renderSinkRe.FindStringIndex(stmt); loc != nil && b.lang != source.Go {
		for _, arg := range callArgs(stmt, loc[1]-1, b.lang) {
			if p := pathOption(arg, b.lang); p != "" {
				writes = append(writes, p)
			} else if p := b.options[strings.TrimSpace(arg)]; p != "" {
				writes = append(writes, p)
			}
		}
	}
	return reads, writes
}
