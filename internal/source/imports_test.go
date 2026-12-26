package source

import "testing"

func TestCanonicalize(t *testing.T) {
	py := "import subprocess as sp\nimport os, pickle as pk\nfrom subprocess import (\n    run,\n    check_output as co,  # noqa\n)\nfrom os import system as sh, path\nfrom shlex import quote\n"
	ts := "import { exec as run, execFile } from \"node:child_process\";\nimport * as proc from 'child_process';\nimport { readFile as rf } from \"fs/promises\";\nconst { execSync: es } = require(\"child_process\");\nconst sh = util.promisify(exec);\n"
	cases := []struct {
		name     string
		lang     Language
		src      string
		in, want string
	}{
		{"py from", Python, py, `run(cmd, shell=True)`, `subprocess.run(cmd, shell=True)`},
		{"py from alias", Python, py, `x = co(cmd)`, `x = subprocess.check_output(cmd)`},
		{"py module alias", Python, py, `sp.run(cmd)`, `subprocess.run(cmd)`},
		{"py module alias 2", Python, py, `pk.loads(data)`, `pickle.loads(data)`},
		{"py os system", Python, py, `sh("ping " + host)`, `os.system("ping " + host)`},
		{"py method untouched", Python, py, `obj.run(cmd)`, `obj.run(cmd)`},
		{"py string untouched", Python, py, `log("sp.run(x)")`, `log("sp.run(x)")`},
		{"py submodule variable", Python, py, `path.exists()`, `path.exists()`},
		{"py not a call", Python, py, `run = 1`, `run = 1`},
		{"py not imported", Python, "x = 1\n", `run(cmd)`, `run(cmd)`},
		{"py import in docstring", Python, "\"\"\"\nfrom subprocess import run\n\"\"\"\n", `run(cmd)`, `run(cmd)`},
		{"ts named alias", TypeScript, ts, `run(cmd)`, `exec(cmd)`},
		{"ts namespace", TypeScript, ts, `proc.exec(cmd)`, `child_process.exec(cmd)`},
		{"ts fs alias", TypeScript, ts, `await rf(p)`, `await readFile(p)`},
		{"ts require alias", TypeScript, ts, `es(cmd)`, `execSync(cmd)`},
		{"ts promisify", TypeScript, ts, `await sh(cmd)`, `await exec(cmd)`},
		{"ts method untouched", TypeScript, ts, `db.run(q)`, `db.run(q)`},
		{"go untouched", Go, "import sp \"os/exec\"\n", `sp.Command(c)`, `sp.Command(c)`},
	}
	for _, c := range cases {
		f := NewFile("x", c.lang, c.src)
		if got := f.canonicalize(c.in); got != c.want {
			t.Errorf("%s: canonicalize(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestCanonicalizeKeepsLocalDefinitions(t *testing.T) {
	f := NewFile("x.py", Python, "from subprocess import run\n")
	f.Funcs = []Func{{Name: "run"}}
	if got := f.canonicalize("run(x)"); got != "run(x)" {
		t.Errorf("local function shadows the import, got %q", got)
	}
	f = NewFile("x.py", Python, "import subprocess as sp\n")
	f.Tools = []Tool{{Params: []string{"sp"}}}
	if got := f.canonicalize("sp.run()"); got != "sp.run()" {
		t.Errorf("parameter shadows the import, got %q", got)
	}
}
