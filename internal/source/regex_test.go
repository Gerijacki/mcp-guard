package source

import (
	"strings"
	"testing"
)

func TestRegexLiterals(t *testing.T) {
	bodies := []string{
		"x.replace(/`/g, \"\"); run(a);",
		"x.replace(/'/g, \"\\\\'\"); run(a);",
		"if (/\\{/.test(x)) { run(a); }",
		"const re = /[/\"'{(]+/g; run(a);",
		"return /a\\/b{/.test(x) || run(a);",
	}
	for _, body := range bodies {
		src := "function f() {\n  " + body + "\n}\nafter();\n"
		open := strings.IndexByte(src, '{')
		if got, want := MatchClose(src, open, TypeScript), strings.Index(src, "\n}")+1; got != want {
			t.Errorf("%s: closing brace at %d, want %d", body, got, want)
		}
	}
}

func TestDivisionAndJSXAreNotRegex(t *testing.T) {
	for _, body := range []string{
		"const a = b / c; const d = \"/\";",
		"const a = (b) / 2 + x[0] / y; run('{');",
		"return <A x={1} /> || <B></B>;",
		"const u = base + \"//x\"; // trailing / {",
	} {
		src := "function f() {\n  " + body + "\n}\n"
		open := strings.IndexByte(src, '{')
		if got, want := MatchClose(src, open, TypeScript), strings.LastIndex(src, "}"); got != want {
			t.Errorf("%s: closing brace at %d, want %d", body, got, want)
		}
	}
}
