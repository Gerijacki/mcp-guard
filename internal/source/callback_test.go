package source

import (
	"reflect"
	"testing"
)

func statements(src string) []string {
	f := NewFile("a.ts", TypeScript, src)
	var out []string
	for _, s := range f.StatementsIn(0, len(f.Content)) {
		out = append(out, s.Text)
	}
	return out
}

// The body of a callback given to a call is read statement by statement.
func TestStatementsOpenCallbackBodies(t *testing.T) {
	got := statements(`return this.safely(context, async (page) => {
  const out = args.path;
  if (args.force) {
    await remove(out);
  }
  await page.pdf({ path: out });
}, 10);
done();
`)
	want := []string{
		"return this.safely(context, async (page) => {",
		"const out = args.path",
		"if (args.force) {",
		"await remove(out)",
		"await page.pdf({ path: out })",
		"}, 10)",
		"done()",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

// An assignment keeps its whole expression: what the callback does to the value is what the
// variable gets.
func TestStatementsKeepAssignedCallbacksWhole(t *testing.T) {
	got := statements(`const names = files.map((f) => {
  return basename(f);
});
`)
	if len(got) != 1 {
		t.Errorf("got %q", got)
	}
}

// A later callback of the same call is opened too.
func TestStatementsOpenEveryCallbackOfACall(t *testing.T) {
	got := statements(`server.addTool({
  check: (value) => {
    validate(value);
  },
  execute: async (args) => {
    await run(args);
  },
});
`)
	want := []string{
		"server.addTool({\n  check: (value) => {",
		"validate(value)",
		"},\n  execute: async (args) => {",
		"await run(args)",
		"},\n})",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}
