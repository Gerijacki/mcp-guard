package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// MCPG004: a tool parameter reaches a shell, an interpreter or the program name of a process.
type commandInjectionRule struct{ ext extension }

type sinkKind int

const (
	sinkShell     sinkKind = iota // parsed by a shell: metacharacters (;, |, $()) inject commands
	sinkCode                      // evaluated as code (eval/exec/new Function)
	sinkProgram                   // chooses which program runs (no shell, but still arbitrary execution)
	sinkScript                    // script text given to osascript -e
	sinkShellList                 // a list ["sh", "-c", script], whatever API it is handed to
)

type cmdSink struct {
	re          *regexp.Regexp
	requires    *regexp.Regexp // extra evidence required in the statement (e.g. shell=True)
	kind        sinkKind
	argIndex    int  // for sinkProgram: which call argument names the program
	commandOnly bool // for sinkShell: only the first argument is parsed by a shell
}

var cmdSinks = map[source.Language][]cmdSink{
	source.Python: {
		{re: regexp.MustCompile(`\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:getoutput|getstatusoutput)\s*\(|\basyncio\.create_subprocess_shell\s*\(|\bcommands\.getoutput\s*\(`), kind: sinkShell},
		{re: regexp.MustCompile(`\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(`), requires: regexp.MustCompile(`\bshell\s*=\s*True\b`), kind: sinkShell},
		{re: regexp.MustCompile(`\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(|\basyncio\.create_subprocess_exec\s*\(`), requires: pyArgvShellRe, kind: sinkShell},
		{re: regexp.MustCompile(`(?:^|[^.\w])(?:eval|exec)\s*\(`), kind: sinkCode},
		{re: regexp.MustCompile(`\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(|\basyncio\.create_subprocess_exec\s*\(`), requires: osascriptRe, kind: sinkScript},
		{re: regexp.MustCompile(`\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(|\basyncio\.create_subprocess_exec\s*\(|\bos\.exec[lv]p?e?\s*\(|\bos\.spawn[lv]p?e?\s*\(`), kind: sinkProgram},
		{re: shellListRe, kind: sinkShellList},
	},
	source.TypeScript: {
		{re: regexp.MustCompile(`(?:^|[^.\w$])(?:exec|execSync|execAsync|execPromise|execP)\s*\(|\b(?:child_process|childProcess|cp)\.(?:exec|execSync)\s*\(|\bexecaCommand(?:Sync)?\s*\(|\bshell\.exec\s*\(`), kind: sinkShell, commandOnly: true},
		{re: regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(`), requires: regexp.MustCompile(`\bshell\s*:\s*(?:true|['"])`), kind: sinkShell},
		{re: regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(`), requires: tsArgvShellRe, kind: sinkShell},
		{re: regexp.MustCompile(`(?:^|[^.\w$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\s*\(`), kind: sinkCode},
		{re: regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|execFileAsync|execa|execaSync)\s*\(`), requires: osascriptRe, kind: sinkScript},
		{re: regexp.MustCompile(`\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(`), kind: sinkProgram},
		{re: regexp.MustCompile(`\bBun\.spawn(?:Sync)?\s*\(`), kind: sinkProgram},
		{re: shellListRe, kind: sinkShellList},
	},
	source.Go: {
		{re: regexp.MustCompile(`\bexec\.Command\s*\(`), requires: goShellRe, kind: sinkShell},
		{re: regexp.MustCompile(`\bexec\.CommandContext\s*\(`), requires: goShellRe, kind: sinkShell},
		{re: regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\(`), requires: osascriptRe, kind: sinkScript},
		{re: regexp.MustCompile(`\bexec\.Command\s*\(`), kind: sinkProgram, argIndex: 0},
		{re: regexp.MustCompile(`\bexec\.CommandContext\s*\(`), kind: sinkProgram, argIndex: 1},
		{re: regexp.MustCompile(`\[\]string\{\s*"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ash)"\s*,\s*"-l?c"\s*,`), kind: sinkShellList},
	},
}

// shellListRe: the head of an argv that runs its third element in a shell. The shell is a
// literal or a variable named after one.
var shellListRe = regexp.MustCompile(`\[\s*(?:["'](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ash)["']|[\w.]*[sS]hell\w*)\s*,\s*["']-l?c["']\s*,`)

var (
	goShellRe = regexp.MustCompile(`"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ash)"\s*,\s*"-c"|"cmd(?:\.exe)?"\s*,\s*"/[cCkK]"|"(?:powershell|pwsh)(?:\.exe)?"`)
	// Interpreter invoked with its "run this string" flag: ["bash", "-c", cmd] / ("sh", ["-c", cmd]).
	pyArgvShellRe = regexp.MustCompile(`\[\s*["'](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ash|cmd|powershell|pwsh)(?:\.exe)?["']\s*,\s*["'](?:-c|-Command|/[cCkK])["']`)
	tsArgvShellRe = regexp.MustCompile(`["'](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|ash|cmd|powershell|pwsh)(?:\.exe)?["']\s*,\s*\[\s*["'](?:-c|-Command|/[cCkK])["']`)
	// Quoting helpers that make a value safe to embed in a shell command.
	shellQuoteRe = regexp.MustCompile(`\bshlex\.(?:quote|join)\s*\(|\bshellescape|\bshell-?quote|(?:^|[^.\w])quote\s*\(|\bescapeShellArg\s*\(|\bshellwords\b|\bshellescape\.Quote\s*\(`)
	// Evidence that the program is restricted to an allowlist: a named list anywhere in the
	// handler, or a membership test on the tainted value itself.
	commandAllowlistRe  = regexp.MustCompile(`(?i)allow(?:ed)?[_-]?(?:list|commands?|cmds?|programs?|binaries|executables)|whitelist`)
	commandMembershipRe = regexp.MustCompile(`\bin\s+[A-Z][A-Z0-9_]{2,}\b|\b[A-Z][A-Z0-9_]{2,}\.(?:includes|has)\s*\(|slices\.Contains\s*\(\s*[A-Z]\w*|\bnot\s+in\s+[A-Z]`)
)

func (commandInjectionRule) Meta() Meta {
	return Meta{
		ID:       "MCPG004",
		Name:     "command-injection",
		Severity: finding.Critical,
		Summary:  "Tool parameter reaches a shell, eval or process execution",
		Description: "A model-controlled value is interpolated into a shell command (os.system, " +
			"subprocess(shell=True), child_process.exec, sh -c), evaluated as code, or used as the " +
			"program to execute. Because tool arguments come from the LLM, anyone who can influence " +
			"the conversation or the content the model reads can run arbitrary commands on the host.",
		Remediation: "Never build shell strings from tool input. Execute a fixed program with an argument " +
			"list (subprocess.run([...]) without shell=True, execFile/spawn without shell, exec.Command " +
			"with separate args), validate arguments against an allowlist, and pass user values after " +
			"'--' so they cannot become flags. Remove eval/exec of tool input entirely.",
		CWE:   []string{"CWE-78", "CWE-94"},
		OWASP: []string{"MCP05:2025", "LLM05:2025", "ASI05:2026"},
	}
}

func (r commandInjectionRule) Check(f *source.File) []finding.Finding {
	return r.CheckTools(f, taintBodies(f))
}

// hasLiteralHead reports whether expr is a list that starts with a string literal.
func hasLiteralHead(expr string, lang source.Language) bool {
	expr = strings.TrimSpace(expr)
	if !strings.HasPrefix(expr, "[") {
		return false
	}
	h := strings.TrimSpace(firstElement(expr, lang))
	return h != "" && (h[0] == '"' || h[0] == '\'')
}

// literalArgv returns the variable that stmt assigns such a list to, or "".
func literalArgv(stmt string, lang source.Language) string {
	if a, ok := parseAssign(stmt); ok && len(a.ids) == 1 && hasLiteralHead(a.rhs, lang) {
		return a.ids[0]
	}
	return ""
}

// fixedHeadArgv returns the variable that stmt assigns a list to when the program in it is a
// value the model has no part in: [converter, pdf_path].
func fixedHeadArgv(stmt string, lang source.Language, taint *taintSet) string {
	a, ok := parseAssign(stmt)
	if !ok || len(a.ids) != 1 || !strings.HasPrefix(strings.TrimSpace(a.rhs), "[") {
		return ""
	}
	head := strings.TrimSpace(firstElement(strings.TrimSpace(a.rhs), lang))
	if head == "" || head[0] == '*' || strings.HasPrefix(head, "...") || taint.find(head) != "" {
		return ""
	}
	return a.ids[0]
}

// CheckTools runs the rule on the given tools (the file's tools plus helper views).
func (r commandInjectionRule) CheckTools(f *source.File, tools []source.Tool) []finding.Finding {
	sinks := cmdSinks[f.Language]
	if sinks == nil {
		return nil
	}
	quoteRe := r.ext.withSanitizers(shellQuoteRe)
	if r.ext.sinks != nil {
		sinks = append(append([]cmdSink(nil), sinks...), cmdSink{re: r.ext.sinks, kind: sinkShell})
	}
	var out []finding.Finding
	for _, t := range tools {
		allowlisted := mentions(f, commandAllowlistRe, t)
		escaped := mentions(f, scriptEscapeRe, t)
		validated := map[string]bool{}   // tainted names that went through a membership test
		literalHead := map[string]bool{} // lists whose first element is a literal program: ["git", ...]
		for _, p := range t.LiteralArgv {
			literalHead[p] = true
		}
		walkTaint(f, t, quoteRe, func(st source.Stmt, taint *taintSet) {
			if id := literalArgv(st.Text, f.Language); id != "" {
				literalHead[id] = true
			}
			if id := fixedHeadArgv(st.Text, f.Language, taint); id != "" {
				literalHead[id] = true
			}
			if commandMembershipRe.MatchString(st.Text) {
				for _, id := range taint.order {
					if taint.has[id] && source.ContainsIdent(st.Text, id) {
						validated[id] = true
					}
				}
			}
			for _, s := range sinks {
				loc := s.re.FindStringIndex(st.Text)
				if loc == nil || (s.requires != nil && !s.requires.MatchString(st.Text)) {
					continue
				}
				args := st.Text[loc[0]:]
				var p string
				switch s.kind {
				case sinkShell, sinkCode:
					if s.commandOnly { // what follows the command are options, not shell text
						if list := callArgs(st.Text, loc[1]-1, f.Language); len(list) > 0 {
							args = list[0]
						}
					}
					if quoteRe.MatchString(args) {
						return
					}
					p = taint.find(args)
				case sinkShellList:
					// Only the script is parsed; what follows it are its positional arguments.
					open := loc[0] + strings.LastIndexAny(st.Text[loc[0]:loc[1]], "[{")
					if list := callArgs(st.Text, open, f.Language); len(list) > 2 && !quoteRe.MatchString(list[2]) {
						p = taint.find(list[2])
					}
				case sinkScript:
					if escaped {
						continue
					}
					for _, script := range scriptArgs(callArgs(st.Text, loc[1]-1, f.Language), f.Language) {
						if p = taint.find(script); p != "" {
							break
						}
					}
				case sinkProgram:
					if allowlisted {
						continue
					}
					open := loc[1] - 1
					callArgsList := callArgs(st.Text, open, f.Language)
					if s.argIndex < len(callArgsList) {
						head := strings.TrimSpace(firstElement(callArgsList[s.argIndex], f.Language))
						if literalHead[strings.TrimLeft(head, "*.")] { // *cmd and ...cmd
							continue
						}
						p = taint.find(head)
						if validated[p] {
							continue
						}
					}
				}
				if p == "" {
					continue
				}
				sev, msg := finding.Critical, ""
				switch s.kind {
				case sinkShell, sinkShellList:
					msg = fmt.Sprintf("%s %q interpolates model-controlled %q into a shell command (command injection).", t.Noun(), t.Name, p)
				case sinkCode:
					msg = fmt.Sprintf("%s %q evaluates model-controlled %q as code (code injection).", t.Noun(), t.Name, p)
				case sinkScript:
					msg = fmt.Sprintf("%s %q puts model-controlled %q into the AppleScript run by osascript (code injection).", t.Noun(), t.Name, p)
				case sinkProgram:
					sev = finding.High
					msg = fmt.Sprintf("%s %q lets the model choose the program to execute via %q without an allowlist.", t.Noun(), t.Name, p)
				}
				out = append(out, newFinding(r.Meta(), f, st.Line, sev, t.Name, msg))
				return // one finding per statement
			}
		})
	}
	return out
}
