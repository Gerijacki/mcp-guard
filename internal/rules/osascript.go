package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// `osascript -e <script>` compiles and runs AppleScript (or JavaScript for Automation), which
// can run shell commands (`do shell script`). Only the script arguments are code: values
// passed after a fixed script reach `on run argv` as plain strings.

var (
	osascriptRe = regexp.MustCompile(`["'\x60](?:/usr/bin/)?osascript["'\x60]`)
	// Evidence that the handler escapes what it puts inside the script.
	scriptEscapeRe = regexp.MustCompile(`(?i)\w*escape\w*\s*\(|\.replace(?:All)?\s*\(\s*(?:/[^/\n]*"[^/\n]*/|'"'|"\\"")`)
)

// scriptArgs returns the arguments that follow "-e" in an osascript call. args are the
// arguments of the process call; argv lists are flattened.
func scriptArgs(args []string, lang source.Language) []string {
	var argv []string
	for _, a := range args {
		a = strings.TrimSpace(a)
		if strings.HasPrefix(a, "[") {
			if end := source.MatchClose(a, 0, lang); end > 0 {
				for _, seg := range source.SplitArgs(a, 1, end, lang) {
					argv = append(argv, strings.TrimSpace(seg.Text(a)))
				}
				continue
			}
		}
		argv = append(argv, a)
	}
	var scripts []string
	seen := false // past the program name
	for i := 0; i < len(argv); i++ {
		switch {
		case osascriptRe.MatchString(argv[i]):
			seen = true
		case seen && strings.Trim(argv[i], "\"'`") == "-e" && i+1 < len(argv):
			scripts = append(scripts, argv[i+1])
			i++
		}
	}
	return scripts
}
