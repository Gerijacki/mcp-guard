package extract

import (
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A body that is a single expression ends with that expression, not with the file.
func TestExpressionArrowBodyEnds(t *testing.T) {
	const after = "\nconst other = 1\nexecSync(`cat ${other}`)\n"
	cases := []struct{ name, code, want string }{
		{"semicolon", "(a) => run(a);" + after, "run(a)"},
		{"no semicolon", "(a) => run(a)" + after, "run(a)"},
		{"chain on new lines", "(a) =>\n  run(a)\n    .toString()\n    .trim()" + after, "run(a)\n    .toString()\n    .trim()"},
		{"ternary on new lines", "(a) => a\n  ? run(a)\n  : other(a)" + after, "a\n  ? run(a)\n  : other(a)"},
		{"operator at line end", "(a) => prefix +\n  a" + after, "prefix +\n  a"},
		{"semicolon inside a string", "(a) => run(`x; ${a}`);" + after, "run(`x; ${a}`)"},
		{"comment before the end", "(a) => run(a) // done; really\n" + after, "run(a)"},
		{"closer of an enclosing call", "(a) => run(a))" + after, "run(a)"},
	}
	for _, c := range cases {
		_, from, to, ok := tsHandler(source.NewFile("a.ts", source.TypeScript, c.code), 0, len(c.code))
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if got := strings.TrimSpace(c.code[from:to]); got != c.want {
			t.Errorf("%s: body = %q, want %q", c.name, got, c.want)
		}
	}
}
