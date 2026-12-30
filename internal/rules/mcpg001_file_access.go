package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG001: a tool parameter reaches a filesystem operation without a containment check.
type fileAccessRule struct{ ext extension }

var (
	fileWriteSinks = compileByLang(map[source.Language]string{
		source.Python:     `\.write_(?:text|bytes)\s*\(|\bos\.(?:remove|unlink|rmdir|removedirs|rename|renames|replace|makedirs|mkdir|chmod|chown|truncate|symlink|link)\s*\(|\bshutil\.(?:rmtree|move|copy|copy2|copyfile|copytree|chown)\s*\(|\.(?:unlink|rmdir|mkdir|symlink_to|hardlink_to)\s*\(|\.touch\s*\(\s*(?:\)|mode\s*=|exist_ok\s*=|0o)`,
		source.TypeScript: `\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|rmdir|rmdirSync|renameSync|createWriteStream|copyFile|copyFileSync|cpSync|mkdirSync|truncateSync|chmod|chmodSync|symlink|symlinkSync|outputFile|outputFileSync|emptyDir|removeSync)\s*\(|\b(?:fs|fsp|fse|fsPromises|promises)\.(?:rm|rename|mkdir|cp|truncate)\s*\(`,
		source.Go:         `\b(?:os|ioutil)\.(?:WriteFile|Create|OpenFile|Remove|RemoveAll|Rename|Mkdir|MkdirAll|Chmod|Chown|Truncate|Symlink|Link)\s*\(`,
	})
	fileReadSinks = compileByLang(map[source.Language]string{
		source.Python:     `(?:^|[^.\w])open\s*\(|\bio\.open\s*\(|\baiofiles\.open\s*\(|\.read_(?:text|bytes)\s*\(|\bos\.(?:listdir|scandir|walk)\s*\(|\bglob\.i?glob\s*\(|\bsend_file\s*\(|\bFileResponse\s*\(|\bPath\s*\([^)]*\)\.open\s*\(|\bzipfile\.ZipFile\s*\(|\btarfile\.open\s*\(|\bsqlite3\.connect\s*\(|\bImage\.open\s*\(`,
		source.TypeScript: `\b(?:readFile|readFileSync|createReadStream|readdir|readdirSync|opendir|opendirSync|readJson|readJsonSync)\s*\(|\bBun\.file\s*\(|\bfs(?:\.promises)?\.(?:stat|lstat|access|open|readlink)\s*\(`,
		source.Go:         `\b(?:os|ioutil)\.(?:ReadFile|Open|ReadDir|Stat|Lstat|Readlink)\s*\(|\bfilepath\.(?:Walk|WalkDir|Glob)\s*\(|\bhttp\.ServeFile\s*\(`,
	})
	// open(p, "w") / open(p, mode="a") turn a Python read sink into a write sink.
	pyWriteModeRe = regexp.MustCompile(`["'](?:[wax]|r\+)[bt+]*["']|mode\s*=\s*["'][wax+]`)

	// Evidence that the handler confines paths to an allowed root.
	// A prefix check only confines paths when the value was normalized first (resolve/realpath/
	// Clean); "/srv/data/../../etc/passwd".startswith("/srv/data") is true.
	pathPrefixRe    = regexp.MustCompile(`\.startswith\s*\(|\.startsWith\s*\(|\bstrings\.HasPrefix\s*\(`)
	pathNormalizeRe = regexp.MustCompile(`\.resolve\s*\(|\brealpath\s*\(|\babspath\s*\(|\bnormpath\s*\(|\bpath\.resolve\s*\(|\bpath\.normalize\s*\(|\bfilepath\.(?:Clean|Abs|EvalSymlinks|Join)\s*\(|\brealpathSync\s*\(|\.canonicalize\s*\(`)
	// Idioms that reduce a value to a single, harmless path component or a rooted clean path.
	pathSanitizeRe = regexp.MustCompile(`\bbasename\s*\(|\bfilepath\.Base\s*\(|\bPurePath\s*\([^)]*\)\.name\b|\bPath\s*\([^)]*\)\.name\b|\bpath\.parse\s*\([^)]*\)\.base\b|(?:filepath|path)\.(?:Clean|normalize)\s*\(\s*["'/]+\s*(?:\+|["'])`)
	pathGuardRe    = regexp.MustCompile(`(?i)is_relative_to|commonpath|path\.relative\s*\(|filepath\.IsLocal|filepath\.Rel\s*\(|OpenRoot|OpenInRoot|securejoin|safe_join|secure_filename|sanitize_?(?:file)?_?path|is_?within|is_?inside|is_?sub_?path|ensure_?within|assert_?(?:within|inside)|validate_?path|validate_\w+_path\s*\(|(?-i:validate[A-Z]\w*Path\s*\()|resolve_?safe|safe_?path|allowed_?(?:dirs?|directories|roots?|paths?)|ALLOWED_(?:DIRS?|DIRECTORIES|ROOTS?|PATHS?)`)
)

// librarySinks are Python libraries whose writing methods have names too common to match on
// their own (save, add, init): they count only in a file that imports the library, and only
// for the argument that names the destination.
var librarySinks = []struct{ imports, call *regexp.Regexp }{
	{pyImportRe(`openpyxl|docx|pptx|PIL`), regexp.MustCompile(`\.save\s*\(`)},
	{pyImportRe(`matplotlib|pandas`), regexp.MustCompile(`\.(?:savefig|to_csv|to_excel|to_parquet)\s*\(`)},
	{pyImportRe(`git`), regexp.MustCompile(`\bRepo\.init\s*\(|\.index\.(?:add|remove)\s*\(`)},
}

func pyImportRe(modules string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^[ \t]*(?:import|from)[ \t]+(?:` + modules + `)\b`)
}

// librarySinkPaths returns the destination arguments of the library writes in stmt.
func librarySinkPaths(f *source.File, stmt string) []string {
	if f.Language != source.Python {
		return nil
	}
	var out []string
	for _, l := range librarySinks {
		if loc := l.call.FindStringIndex(stmt); loc != nil && l.imports.MatchString(f.Content) {
			if args := callArgs(stmt, loc[1]-1, f.Language); len(args) > 0 {
				out = append(out, args[0])
			}
		}
	}
	return out
}

// The calls that take the data to write after (or, for a Python path object, instead of) the
// path. A model that only chooses the contents does not choose which file is touched.
var writeDataCalls = compileByLang(map[source.Language]string{
	source.Python:     `\.write_(?:text|bytes)\s*\(`,
	source.TypeScript: `\b(?:writeFile|writeFileSync|appendFile|appendFileSync|outputFile|outputFileSync)\s*\(`,
	source.Go:         `\b(?:os|ioutil)\.WriteFile\s*\(`,
})

// withoutContents removes the data arguments of the writes in stmt, keeping those that read a
// file themselves: writeFile(dest, readFileSync(src)) still names src.
func withoutContents(stmt string, lang source.Language, reads *regexp.Regexp) string {
	re := writeDataCalls[lang]
	if re == nil {
		return stmt
	}
	var out strings.Builder
	done := 0
	for _, loc := range re.FindAllStringIndex(stmt, -1) {
		open := loc[1] - 1
		end := source.MatchClose(stmt, open, lang)
		if open < done || end < 0 {
			continue
		}
		out.WriteString(stmt[done : open+1])
		for i, seg := range source.SplitArgs(stmt, open+1, end, lang) {
			arg := seg.Text(stmt)
			if (i == 0 && lang != source.Python) || reads.MatchString(arg) {
				out.WriteString(arg + ",")
			}
		}
		done = end
	}
	out.WriteString(stmt[done:])
	return out.String()
}

// The list in lines.extend(open(p)) receives what was read; it is not the path.
var collectorRe = regexp.MustCompile(`^(\s*(?:await\s+)?)[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(\.(?:append|extend|push)\s*\()`)

// Node's path.join also collapses "..". Python's os.path.join does not.
var tsJoinRe = regexp.MustCompile(`\bpath\.(?:posix\.|win32\.)?join\s*\(`)

// A temporary file or directory gets a name the server generates, so the model does not choose
// its path unless it also chooses the directory (dir=).
var (
	pyTempRe    = regexp.MustCompile(`\btempfile\.(?:NamedTemporaryFile|TemporaryFile|SpooledTemporaryFile|TemporaryDirectory|mkstemp|mkdtemp|gettempdir)\s*\(`)
	pyTempDirRe = regexp.MustCompile(`\bdir\s*=`)
)

func pathPropagates(_, rhs string, _ *taintSet) bool {
	return !pyTempRe.MatchString(rhs) || pyTempDirRe.MatchString(rhs)
}

// pathCleanRe: an assignment whose right-hand side matches it no longer carries taint.
var pathCleanRe = regexp.MustCompile(pathGuardRe.String() + "|" + pathSanitizeRe.String())

func (fileAccessRule) Meta() Meta {
	return Meta{
		ID:       "MCPG001",
		Name:     "unrestricted-file-access",
		Severity: finding.High,
		Summary:  "Tool parameter reaches a filesystem operation without a path containment check",
		Description: "A tool passes a model-controlled path straight to a filesystem API. Because the LLM " +
			"(or a prompt injection it has read) chooses the value, it can use absolute paths or `../` " +
			"sequences to read, overwrite or delete any file the server process can access " +
			"(SSH keys, cloud credentials, other MCP configs, source code).",
		Remediation: "Resolve the path (realpath/resolve, following symlinks) and verify it stays inside an " +
			"explicit allowed root before using it (Python: Path.resolve().is_relative_to(ROOT); " +
			"Node: path.relative(ROOT, p) must not start with '..'; Go: os.OpenRoot / filepath.IsLocal). " +
			"Prefer read-only access unless writes are required.",
		CWE:   []string{"CWE-22", "CWE-73"},
		OWASP: []string{"MCP02:2025", "LLM06:2025", "ASI02:2026"},
	}
}

func (r fileAccessRule) Check(f *source.File) []finding.Finding {
	return r.CheckTools(f, taintBodies(f))
}

// CheckTools runs the rule on the given tools (the file's tools plus helper views).
func (r fileAccessRule) CheckTools(f *source.File, tools []source.Tool) []finding.Finding {
	writes, reads := fileWriteSinks[f.Language], fileReadSinks[f.Language]
	if writes == nil {
		return nil
	}
	guardRe, sanitizeRe, cleanRe := r.ext.withSanitizers(pathGuardRe), r.ext.withSanitizers(pathSanitizeRe), pathCleanRe
	if r.ext.sanitizers != nil {
		cleanRe = r.ext.withSanitizers(pathCleanRe)
	}
	confiners := newPathConfiners(f, guardRe)
	propagates := func(id, rhs string, taint *taintSet) bool {
		return pathPropagates(id, rhs, taint) && taint.find(confiners.mask(rhs)) != ""
	}
	var out []finding.Finding
	for _, t := range tools {
		guard, protected := newValueGuard(f, &t, guardRe)
		if protected {
			continue
		}
		normalized := mentions(f, pathNormalizeRe, t) || (f.Language == source.TypeScript && mentions(f, tsJoinRe, t))
		guarded := false
		browser := browserPaths{lang: f.Language, options: map[string]string{}}
		walkTaintWith(f, t, cleanRe, propagates, func(st source.Stmt, taint *taintSet) {
			if guarded {
				return
			}
			guard.apply(st.Text, taint)
			if normalized && pathPrefixRe.MatchString(st.Text) && taint.find(st.Text) != "" {
				guarded = true
				return
			}
			library := ""
			for _, arg := range librarySinkPaths(f, st.Text) {
				if taint.find(arg) != "" {
					library = arg
				}
			}
			browser.remember(st.Text, taint)
			uploaded, rendered := browser.in(st.Text)
			for _, arg := range append(uploaded, rendered...) {
				if taint.find(arg) != "" {
					library = arg // the only argument of the call that names a file
				}
			}
			isWrite := writes.MatchString(st.Text) || (library != "" && !contains(uploaded, library))
			isRead := !isWrite && (reads.MatchString(st.Text) || contains(uploaded, library) || (r.ext.sinks != nil && r.ext.sinks.MatchString(st.Text)))
			if isRead && f.Language == source.Python && pyWriteModeRe.MatchString(st.Text) {
				isWrite, isRead = true, false
			}
			if (!isWrite && !isRead) || sanitizeRe.MatchString(st.Text) || guard.covers(st.Text) {
				return
			}
			p := taint.find(withoutContents(collectorRe.ReplaceAllString(confiners.mask(st.Text), "${1}${2}"), f.Language, reads))
			if library != "" {
				p = taint.find(library)
			}
			if p == "" {
				return
			}
			sev, op := finding.High, "write/delete"
			if isRead {
				sev, op = finding.Medium, "read"
			}
			out = append(out, newFinding(r.Meta(), f, st.Line, sev, t.Name, fmt.Sprintf(
				"%s %q passes model-controlled %q to a file %s operation without checking it stays inside an allowed directory (path traversal).",
				t.Noun(), t.Name, p, op)))
		})
	}
	return out
}
