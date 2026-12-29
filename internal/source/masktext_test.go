package source

import "testing"

func TestMaskStringText(t *testing.T) {
	for _, c := range []struct {
		lang     Language
		in, want string
	}{
		{TypeScript, "read(\"manifest.json\", path)", "read(\"             \", path)"},
		{TypeScript, "exec(`ls dir ${dir} x`)", "exec(`       ${dir}  `)"},
		{TypeScript, "f(`a ${b ? `c ${d}` : e} g`)", "f(`  ${b ? `  ${d}` : e}  `)"},
		{TypeScript, "f('${a}', `\\${b}`)", "f('    ', `     `)"},
		{Python, `open(f"dir/{name}.md", "name")`, `open(f"    {name}   ", "    ")`},
		{Python, `open(rF'{{a}} {b!r:>4}')`, `open(rF'      {b!r:>4}')`},
		{Python, `"{path}".format(path=p)`, `"      ".format(path=p)`},
		{Python, `f"""x {a["k"]} y"""`, `f"""  {a[" "]}  """`},
		{Go, "Sprintf(\"{id} %s\", id)", "Sprintf(\"       \", id)"},
		{TypeScript, "f(`open ${a", "f(`     ${a"},
	} {
		if got := MaskStringText(c.in, c.lang); got != c.want {
			t.Errorf("MaskStringText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
