package rules

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG012: a tool parameter becomes an argument of a well-known CLI without "--", so a
// value starting with "-" is parsed as an option (argument injection).
type argInjectionRule struct{ ext extension }

// Programs whose options can write files, run commands, load config or exfiltrate data.
var optionDangerousPrograms = map[string]bool{
	"git": true, "curl": true, "wget": true, "tar": true, "find": true, "rsync": true, "ssh": true, "scp": true,
	"sftp": true, "npm": true, "npx": true, "pnpm": true, "yarn": true, "pip": true, "pip3": true, "docker": true,
	"kubectl": true, "sed": true, "awk": true, "zip": true, "unzip": true, "7z": true, "make": true,
	"psql": true, "mysql": true, "sqlite3": true, "ffmpeg": true, "convert": true, "gcc": true, "xargs": true,
}

var (
	argSinks = map[source.Language]*regexp.Regexp{
		source.Python:     regexp.MustCompile(`\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(|\basyncio\.create_subprocess_exec\s*\(`),
		source.TypeScript: regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(`),
		source.Go:         regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\(`),
	}
	// Evidence that a leading "-" is rejected or the value is validated by pattern.
	dashGuardRe = regexp.MustCompile(`(?i)\.startswith\s*\(\s*["']-|\.startsWith\s*\(\s*["']-|strings\.HasPrefix\s*\([^,]+,\s*"-"|\.lstrip\s*\(\s*["']-|\bre\.(?:fullmatch|match)\s*\(|\.MatchString\s*\(|\.test\s*\(|isalnum\s*\(|isalpha\s*\(|isidentifier\s*\(|isdigit\s*\(|\bregexp\.(?:MustCompile|Compile)\b|validate_?(?:git_?)?(?:ref|revision|branch_?name)\w*\s*\(|(?:assert|ensure|validate|check)_?\w*(?:argv|flags)\w*\s*\(`)
	shellTrueRe = regexp.MustCompile(`\bshell\s*(?:=|:)\s*(?:True|true)\b`)
)

func (argInjectionRule) Meta() Meta {
	return Meta{
		ID:       "MCPG012",
		Name:     "argument-injection",
		Severity: finding.High,
		Summary:  "Tool parameter passed to a CLI without `--`, so it can be parsed as an option",
		Description: "A model-controlled value is placed in the argument list of a program such as git, curl, tar, " +
			"find or ssh. Avoiding the shell does not help: a value like `--output=/etc/cron.d/x`, `-c core.sshCommand=...` " +
			"or `--upload-pack=...` is parsed as an option and can write files, run commands or leak data. " +
			"This is the bug class behind several MCP server CVEs (git, filesystem and fetch tools).",
		Remediation: "Put `--` before user-supplied positional arguments (`[\"git\", \"log\", \"--\", branch]`), reject " +
			"values that start with `-`, validate values against a pattern or allowlist, and prefer a library " +
			"API over spawning the CLI.",
		CWE:   []string{"CWE-88"},
		OWASP: []string{"MCP05:2025", "LLM05:2025", "ASI02:2026"},
	}
}

func (r argInjectionRule) Check(f *source.File) []finding.Finding {
	return r.CheckTools(f, taintBodies(f))
}

// CheckTools runs the rule on the given tools (the file's tools plus helper views).
func (r argInjectionRule) CheckTools(f *source.File, tools []source.Tool) []finding.Finding {
	sink := argSinks[f.Language]
	if sink == nil {
		return nil
	}
	guardRe := r.ext.withSanitizers(dashGuardRe)
	if !containsAny(f.Content, "subprocess", "spawn", "execFile", "execa", "exec.Command", "create_subprocess_exec") {
		return nil
	}
	var out []finding.Finding
	for _, t := range tools {
		if mentions(f, guardRe, t) {
			continue
		}
		lists := newArgLists(t)
		validated := map[string]bool{}
		walkTaint(f, t, shellQuoteRe, func(st source.Stmt, taint *taintSet) {
			lists.record(st.Text, f.Language)
			if commandMembershipRe.MatchString(st.Text) {
				for _, id := range taint.order {
					if taint.has[id] && source.ContainsIdent(st.Text, id) {
						validated[id] = true
					}
				}
			}
			loc := sink.FindStringIndex(st.Text)
			if loc == nil || shellTrueRe.MatchString(st.Text) {
				return
			}
			elems := lists.expand(argvElements(st.Text, loc, f.Language, lists))
			if len(elems) < 2 {
				return
			}
			prog := strings.ToLower(path.Base(strings.Trim(strings.TrimSpace(elems[0]), "\"'`")))
			if !optionDangerousPrograms[prog] {
				return
			}
			for i := 1; i < len(elems); i++ {
				e := strings.TrimSpace(elems[i])
				if e == `"--"` || e == `'--'` {
					return // everything after "--" is positional
				}
				if prog == "npx" && isLiteral(e) && !strings.HasPrefix(e[1:], "-") {
					return // the package is named: what follows is for it, not for npx
				}
				if boundValueRe.MatchString(e) {
					continue // --since=<value> cannot be read as another option
				}
				if valueFlags[prog][strings.Trim(strings.TrimSpace(elems[i-1]), "\"'")] {
					continue // docker build -t <value>: the flag takes it, whatever it starts with
				}
				if p := taint.find(e); p != "" && !validated[p] && !strings.HasPrefix(e, "...") {
					out = append(out, newFinding(r.Meta(), f, st.Line, finding.High, t.Name, fmt.Sprintf(
						"%s %q passes model-controlled %q as an argument of %s without \"--\", so a value starting with \"-\" is parsed as an option (argument injection).",
						t.Noun(), t.Name, p, prog)))
					return
				}
			}
		})
	}
	return out
}

// isLiteral reports whether the element is written as a string, with nothing interpolated.
func isLiteral(e string) bool {
	return len(e) > 1 && (e[0] == '"' || e[0] == '\'' || e[0] == '`') && e[len(e)-1] == e[0] && !strings.Contains(e, "${")
}

// valueFlags lists, per program, options that always take the next argument as their value.
// Only unambiguous ones belong here: a flag that may stand alone would hide an injection.
var valueFlags = map[string]map[string]bool{
	"docker": {"-t": true, "--tag": true, "--platform": true},
}

// argvElements returns the program followed by its arguments for the process call at loc.
func argvElements(stmt string, loc []int, lang source.Language, lists argLists) []string {
	args := callArgs(stmt, loc[1]-1, lang)
	if len(args) == 0 {
		return nil
	}
	switch lang {
	case source.Go:
		if strings.Contains(stmt[loc[0]:loc[1]], "Context") && len(args) > 0 {
			args = args[1:]
		}
		return args
	case source.TypeScript:
		elems := []string{args[0]}
		if len(args) > 1 {
			elems = append(elems, listElements(args[1], lang, lists)...)
		}
		return elems
	default:
		return listElements(args[0], lang, lists)
	}
}

// listElements splits a list literal ("[a, b]") or resolves a variable holding one.
func listElements(s string, lang source.Language, lists argLists) []string {
	s = strings.TrimSpace(s)
	if l, ok := lists[s]; ok {
		return l
	}
	items, _ := literalElements(s, lang)
	return items
}

// argLists holds the elements of the list variables of a handler, as written:
// cmd = ["git", "log"] and then cmd.append(branch).
type argLists map[string][]string

var (
	listPushRe   = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\.(push|append|extend)\s*\(([\s\S]*)\)$`)
	goAppendRe   = regexp.MustCompile(`^append\s*\(\s*([A-Za-z_]\w*)\s*,([\s\S]*)\)$`)
	boundValueRe = regexp.MustCompile("^f?[\"'`]-{1,2}[\\w-]+=")
)

// newArgLists starts from the lists a helper receives from its caller.
func newArgLists(t source.Tool) argLists {
	l := argLists{}
	for param, head := range t.OpenArgv {
		l[param] = []string{param}
		if head != "" {
			l[param] = []string{head, param}
		}
	}
	return l
}

// open returns the parameters of fn that receive a list where a tainted element is not
// preceded by "--", with the literal each list starts with.
func (l argLists) open(fn source.Func, args []string, taint *taintSet, lang source.Language) map[string]string {
	var out map[string]string
	for i, arg := range args {
		if i >= len(fn.Params) {
			break
		}
		arg = strings.TrimSpace(arg)
		elems, ok := l[strings.TrimSuffix(arg, "...")]
		if !ok {
			if elems, ok = literalElements(arg, lang); !ok {
				continue
			}
		}
		elems = l.expand(elems)
		for _, e := range elems {
			e = strings.TrimSpace(e)
			if e == `"--"` || e == `'--'` {
				break
			}
			if boundValueRe.MatchString(e) || strings.HasPrefix(e, "...") || taint.find(e) == "" {
				continue
			}
			head := strings.TrimSpace(elems[0])
			if head == "" || !strings.ContainsRune("\"'`", rune(head[0])) {
				head = ""
			}
			if out == nil {
				out = map[string]string{}
			}
			out[fn.Params[i]] = head
			break
		}
	}
	return out
}

// record follows one statement that creates or grows a list.
func (l argLists) record(stmt string, lang source.Language) {
	if m := listPushRe.FindStringSubmatch(stmt); m != nil {
		name, arg := m[1], strings.TrimSpace(m[3])
		if _, ok := l[name]; !ok {
			return
		}
		if m[2] == "extend" {
			if items, ok := literalElements(arg, lang); ok {
				l[name] = append(l[name], items...)
			} else {
				l[name] = append(l[name], "*"+arg)
			}
			return
		}
		for _, seg := range source.SplitArgs(arg, 0, len(arg), lang) {
			l[name] = append(l[name], seg.Text(arg))
		}
		return
	}
	a, ok := parseAssign(stmt)
	if !ok || len(a.ids) != 1 {
		return
	}
	name, rhs := a.ids[0], strings.TrimSpace(a.rhs)
	if lang == source.Go {
		if m := goAppendRe.FindStringSubmatch(rhs); m != nil {
			if base, ok := l[m[1]]; ok {
				rest := strings.TrimSpace(m[2])
				items := append([]string(nil), base...)
				for _, seg := range source.SplitArgs(rest, 0, len(rest), lang) {
					items = append(items, seg.Text(rest))
				}
				l[name] = items
			}
			return
		}
		if body, ok := strings.CutPrefix(rhs, "[]string{"); ok {
			if body, ok = strings.CutSuffix(body, "}"); ok {
				rhs = "[" + body + "]"
			}
		}
	}
	items, ok := literalElements(rhs, lang)
	switch {
	case !ok:
		if a.overwrite && !source.ContainsIdent(rhs, name) {
			delete(l, name)
		}
	case a.overwrite:
		l[name] = items
	default: // cmd += [...]
		l[name] = append(l[name], items...)
	}
}

// expand replaces a spread of a known list (*args, ...args, args...) with its elements, so
// that a "--" inside the list counts.
func (l argLists) expand(elems []string) []string {
	var out []string
	for _, e := range elems {
		name := strings.TrimSpace(e)
		spread := strings.HasPrefix(name, "*") || strings.HasPrefix(name, "...") || strings.HasSuffix(name, "...")
		name = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(name, "..."), "*"), "...")
		if items, ok := l[name]; ok && spread {
			out = append(out, items...)
			continue
		}
		out = append(out, e)
	}
	return out
}

// literalElements splits a list literal.
func literalElements(s string, lang source.Language) ([]string, bool) {
	if !strings.HasPrefix(s, "[") {
		return nil, false
	}
	close := source.MatchClose(s, 0, lang)
	if close < 0 {
		return nil, false
	}
	var out []string
	for _, seg := range source.SplitArgs(s, 1, close, lang) {
		out = append(out, seg.Text(s))
	}
	return out, true
}
