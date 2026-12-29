package source

import "testing"

func TestStatementsJoinMultilineTernary(t *testing.T) {
	src := "const url = id\n  ? `${base}/items/${id}`\n  : `${base}/items`;\nsend(url);\n"
	f := NewFile("a.ts", TypeScript, src)
	st := f.StatementsIn(0, len(f.Content))
	if len(st) != 2 {
		t.Fatalf("got %d statements, want 2: %+v", len(st), st)
	}
}
