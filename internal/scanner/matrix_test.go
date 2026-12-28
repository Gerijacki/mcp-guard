package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/rules"
)

// The detection matrix crosses vulnerability classes with the ways a tool parameter can
// reach the sink, in each language. Every cell is a server that must be reported and a twin,
// with the same shape and a safe sink, that must stay quiet. Cells the engine cannot handle
// yet are listed in matrixGaps: the test fails when one starts passing, so the list only
// shrinks on purpose.

type sinkPair struct{ rule, vulnerable, safe string }

// Sinks use a variable called input and return a value.
var pySinks = map[string]sinkPair{
	"file": {"MCPG001", `return open(input).read()`, `path = os.path.realpath(os.path.join("/data", input))
if not path.startswith("/data/"):
    raise ValueError("outside")
return open(path).read()`},
	"command": {"MCPG004", `return subprocess.check_output("ls " + input, shell=True)`, `return subprocess.check_output(["ls", "--", input])`},
	"sql":     {"MCPG005", `return db.execute(f"SELECT * FROM t WHERE n = '{input}'")`, `return db.execute("SELECT * FROM t WHERE n = ?", (input,))`},
	"ssrf": {"MCPG009", `return requests.get(input).text`, `if urlparse(input).hostname not in ALLOWED_HOSTS:
    raise ValueError("host")
return requests.get(input).text`},
	"deserialization": {"MCPG010", `return pickle.loads(base64.b64decode(input))`, `return json.loads(input)`},
}

var tsSinks = map[string]sinkPair{
	"file": {"MCPG001", `return fs.readFileSync(input, "utf8");`, `const resolved = path.resolve("/data", input);
if (!resolved.startsWith("/data/")) throw new Error("outside");
return fs.readFileSync(resolved, "utf8");`},
	"command": {"MCPG004", `return execSync("ls " + input).toString();`, `return execFileSync("ls", ["--", input]).toString();`},
	"sql":     {"MCPG005", "return db.query(`SELECT * FROM t WHERE n = '${input}'`);", `return db.query("SELECT * FROM t WHERE n = ?", [input]);`},
	"ssrf": {"MCPG009", `return fetch(input);`, `if (!ALLOWED_HOSTS.has(new URL(input).hostname)) throw new Error("host");
return fetch(input);`},
	"deserialization": {"MCPG010", `return require(input);`, `return JSON.parse(input);`},
}

var goSinks = map[string]sinkPair{
	"file": {"MCPG001", `b, _ := os.ReadFile(input)
return string(b)`, `resolved := filepath.Join("/data", input)
if !strings.HasPrefix(resolved, "/data/") {
	return ""
}
b, _ := os.ReadFile(resolved)
return string(b)`},
	"command": {"MCPG004", `out, _ := exec.Command("sh", "-c", "ls "+input).Output()
return string(out)`, `out, _ := exec.Command("ls", "--", input).Output()
return string(out)`},
	"sql": {"MCPG005", `rows, _ := db.Query("SELECT * FROM t WHERE n = '" + input + "'")
return fmt.Sprint(rows)`, `rows, _ := db.Query("SELECT * FROM t WHERE n = ?", input)
return fmt.Sprint(rows)`},
	"ssrf": {"MCPG009", `resp, _ := http.Get(input)
return resp.Status`, `u, err := url.Parse(input)
if err != nil || !allowedHosts[u.Hostname()] {
	return ""
}
resp, _ := http.Get(input)
return resp.Status`},
}

// indent prefixes every line of code.
func indent(code, prefix string) string {
	return prefix + strings.ReplaceAll(code, "\n", "\n"+prefix)
}

const pyHeader = `import base64, json, os, pickle, subprocess
from urllib.parse import urlparse
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("m")
`

func pyHandler(body string) string {
	return "\n@mcp.tool()\ndef run_tool(input: str):\n" + indent(body, "    ") + "\n"
}

// pyShapes returns the files of a server whose tool reaches sink in the given way.
var pyShapes = map[string]func(sink string) map[string]string{
	"direct": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + pyHandler(s)}
	},
	"helper": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + "\ndef work(input):\n" + indent(s, "    ") + "\n" + pyHandler("return work(input)")}
	},
	"other-file": func(s string) map[string]string {
		return map[string]string{
			"helpers.py": "import base64, json, os, pickle, subprocess\nfrom urllib.parse import urlparse\nimport requests\n\ndef work(input):\n" + indent(s, "    ") + "\n",
			"server.py":  pyHeader + "from helpers import work\n" + pyHandler("return work(input)"),
		}
	},
	// The tool and the function it wraps share a name, so the import renames the function.
	"aliased-import": func(s string) map[string]string {
		return map[string]string{
			"helpers.py": "import base64, json, os, pickle, subprocess\nfrom urllib.parse import urlparse\nimport requests\n\ndef run_tool(input):\n" + indent(s, "    ") + "\n",
			"server.py":  pyHeader + "from helpers import run_tool as run_tool_impl\n" + pyHandler("return run_tool_impl(input)"),
		}
	},
	"static-method": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + "\nclass Worker:\n    @staticmethod\n    def work(input):\n" + indent(s, "        ") + "\n" + pyHandler("return Worker.work(input)")}
	},
	"instance-method": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + "\nclass Worker:\n    def work(self, input):\n" + indent(s, "        ") + "\n\nworker = Worker()\n" + pyHandler("return worker.work(input)")}
	},
	"imported-instance": func(s string) map[string]string {
		return map[string]string{
			"worker.py": "import base64, json, os, pickle, subprocess\nfrom urllib.parse import urlparse\nimport requests\n\nclass Worker:\n    def work(self, input):\n" + indent(s, "        ") + "\n",
			"server.py": pyHeader + "from worker import Worker\n\nworker = Worker()\n" + pyHandler("return worker.work(input)"),
		}
	},
	"field-method": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + "\nclass Worker:\n    def work(self, input):\n" + indent(s, "        ") +
			"\n\nclass Service:\n    def __init__(self):\n        self.worker = Worker()\n\n    def handle(self, input):\n        return self.worker.work(input)\n\nservice = Service()\n" +
			pyHandler("return service.handle(input)")}
	},
	"own-method": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + "\nclass Service:\n    def work(self, input):\n" + indent(s, "        ") +
			"\n\n    def setup(self):\n        @mcp.tool()\n        def run_tool(input: str):\n            return self.work(input)\n\nService().setup()\n"}
	},
	"through-object": func(s string) map[string]string {
		return map[string]string{"server.py": pyHeader + "\ndef work(options):\n    input = options[\"value\"]\n" + indent(s, "    ") + "\n" +
			pyHandler("options = {\"value\": input}\nreturn work(options)")}
	},
}

const tsHeader = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { execSync, execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";

const server = new McpServer({ name: "m", version: "1.0.0" });
`

const tsImports = `import { execSync, execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
`

func tsTool(body string) string {
	return "\nserver.tool(\"run_tool\", \"Run\", { input: z.string() }, async ({ input }) => {\n" + indent(body, "  ") + "\n});\n"
}

func tsFunc(head, body string) string { return head + " {\n" + indent(body, "  ") + "\n}\n" }

var tsShapes = map[string]func(sink string) map[string]string{
	"direct": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + tsTool(s)}
	},
	"helper": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + tsFunc("\nfunction work(input: string)", s) + tsTool("return work(input);")}
	},
	"other-file": func(s string) map[string]string {
		return map[string]string{
			"helpers.ts": tsImports + tsFunc("\nexport function work(input: string)", s),
			"server.ts":  tsHeader + "import { work } from \"./helpers.js\";\n" + tsTool("return work(input);"),
		}
	},
	"static-method": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + "\nclass Worker {\n" + indent(tsFunc("static work(input: string)", s), "  ") + "\n}\n" + tsTool("return Worker.work(input);")}
	},
	"instance-method": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + "\nclass Worker {\n" + indent(tsFunc("work(input: string)", s), "  ") + "\n}\nconst worker = new Worker();\n" + tsTool("return worker.work(input);")}
	},
	"imported-instance": func(s string) map[string]string {
		return map[string]string{
			"worker.ts": tsImports + "\nexport class Worker {\n" + indent(tsFunc("async work(input: string)", s), "  ") + "\n}\n",
			"server.ts": tsHeader + "import { Worker } from \"./worker.js\";\nconst worker = new Worker();\n" + tsTool("return worker.work(input);"),
		}
	},
	"field-method": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + "\nclass Worker {\n" + indent(tsFunc("work(input: string)", s), "  ") +
			"\n}\nclass Service {\n  private worker = new Worker();\n  handle(input: string) {\n    return this.worker.work(input);\n  }\n}\nconst service = new Service();\n" +
			tsTool("return service.handle(input);")}
	},
	"own-method": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + "\nclass Service {\n" + indent(tsFunc("private work(input: string)", s), "  ") +
			"\n  setup() {" + indent(tsTool("return this.work(input);"), "    ") + "\n  }\n}\nnew Service().setup();\n"}
	},
	"dispatched-method": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + "import { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\n" +
			"\nclass Service {\n  setup() {\n    server.setRequestHandler(CallToolRequestSchema, async (request) => {\n      switch (request.params.name) {\n        case \"run_tool\":\n          return await this.work(request.params.arguments);\n      }\n    });\n  }\n" +
			indent(tsFunc("private async work(args: any)", "const { input } = args;\n"+s), "  ") + "\n}\nnew Service().setup();\n"}
	},
	"through-object": func(s string) map[string]string {
		return map[string]string{"server.ts": tsHeader + tsFunc("\nfunction work({ input }: { input: string })", s) +
			tsTool("const options = { input };\nreturn work(options);")}
	},
}

const goImports = `package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var db *sql.DB
`

func goServer(call, setup string) string {
	return `
func main() {
	s := server.NewMCPServer("m", "1.0.0")
` + setup + `	s.AddTool(mcp.NewTool("run_tool", mcp.WithDescription("Run"), mcp.WithString("input", mcp.Required())), handle)
}

func handle(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	input, err := req.RequireString("input")
	if err != nil {
		return nil, err
	}
` + indent(call, "\t") + "\n}\n"
}

const goReturn = "return mcp.NewToolResultText(out), nil"

func goFunc(head, body string) string {
	return "\n" + head + " string {\n" + indent(body, "\t") + "\n}\n"
}

var goShapes = map[string]func(sink string) map[string]string{
	"direct": func(s string) map[string]string {
		body := "out := func() string {\n" + indent(s, "\t") + "\n}()\n" + goReturn
		return map[string]string{"main.go": goImports + goServer(body, "")}
	},
	"helper": func(s string) map[string]string {
		return map[string]string{"main.go": goImports + goServer("out := work(input)\n"+goReturn, "") + goFunc("func work(input string)", s)}
	},
	"other-file": func(s string) map[string]string {
		return map[string]string{
			"main.go": goImports + goServer("out := work(input)\n"+goReturn, ""),
			"work.go": goImports + goFunc("func work(input string)", s),
		}
	},
	"instance-method": func(s string) map[string]string {
		return map[string]string{"main.go": goImports + "\ntype Worker struct{}\n" + goFunc("func (w *Worker) Work(input string)", s) +
			goServer("w := &Worker{}\nout := w.Work(input)\n"+goReturn, "")}
	},
	"imported-instance": func(s string) map[string]string {
		return map[string]string{
			"main.go": goImports + "\nvar worker = &Worker{}\n" + goServer("out := worker.Work(input)\n"+goReturn, ""),
			"work.go": goImports + "\ntype Worker struct{}\n" + goFunc("func (w *Worker) Work(input string)", s),
		}
	},
	"field-method": func(s string) map[string]string {
		return map[string]string{"main.go": goImports + "\ntype Worker struct{}\n" + goFunc("func (w *Worker) Work(input string)", s) +
			"\ntype Service struct{ worker *Worker }\n" + goFunc("func (s *Service) Handle(input string)", "return s.worker.Work(input)") +
			"\nvar service = &Service{worker: &Worker{}}\n" + goServer("out := service.Handle(input)\n"+goReturn, "")}
	},
	"interface-method": func(s string) map[string]string {
		return map[string]string{"main.go": goImports + "\ntype Doer interface{ Work(input string) string }\ntype Worker struct{}\n" +
			goFunc("func (w *Worker) Work(input string)", s) + "\nvar doer Doer = &Worker{}\n" + goServer("out := doer.Work(input)\n"+goReturn, "")}
	},
	"own-method": func(s string) map[string]string {
		return map[string]string{"main.go": goImports + "\ntype Service struct{}\n" + goFunc("func (sv *Service) work(input string)", s) + `
func (sv *Service) handle(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	input, err := req.RequireString("input")
	if err != nil {
		return nil, err
	}
	return mcp.NewToolResultText(sv.work(input)), nil
}

func main() {
	s := server.NewMCPServer("m", "1.0.0")
	sv := &Service{}
	s.AddTool(mcp.NewTool("run_tool", mcp.WithDescription("Run"), mcp.WithString("input", mcp.Required())), sv.handle)
}
`}
	},
	"through-object": func(s string) map[string]string {
		return map[string]string{"main.go": goImports + "\ntype options struct{ value string }\n" +
			goFunc("func work(o options)", "input := o.value\n"+s) + goServer("o := options{value: input}\nout := work(o)\n"+goReturn, "")}
	},
}

// matrixGaps are the vulnerable cells that are not reported yet.
var matrixGaps = []string{}

// matrixNoise are the safe cells that are reported anyway.
var matrixNoise = []string{}

func TestDetectionMatrix(t *testing.T) {
	languages := map[string]struct {
		sinks  map[string]sinkPair
		shapes map[string]func(string) map[string]string
	}{
		"python":     {pySinks, pyShapes},
		"typescript": {tsSinks, tsShapes},
		"go":         {goSinks, goShapes},
	}
	reports := func(t *testing.T, files map[string]string, rule string) bool {
		t.Helper()
		dir := t.TempDir()
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(res.Findings, func(f finding.Finding) bool { return f.RuleID == rule })
	}
	var gaps, noise []string
	total := 0
	for lang, l := range languages {
		for class, pair := range l.sinks {
			for shape, build := range l.shapes {
				cell := lang + "/" + class + "/" + shape
				total++
				if !reports(t, build(pair.vulnerable), pair.rule) {
					gaps = append(gaps, cell)
				}
				if reports(t, build(pair.safe), pair.rule) {
					noise = append(noise, cell)
				}
			}
		}
	}
	sort.Strings(gaps)
	sort.Strings(noise)
	t.Logf("detected %d of %d vulnerable cells; %d safe cells reported", total-len(gaps), total, len(noise))
	compare := func(name string, got, want []string) {
		for _, c := range got {
			if !slices.Contains(want, c) {
				t.Errorf("%s: new entry %q", name, c)
			}
		}
		for _, c := range want {
			if !slices.Contains(got, c) {
				t.Errorf("%s: %q passes now, remove it from the list", name, c)
			}
		}
	}
	compare("matrixGaps", gaps, matrixGaps)
	compare("matrixNoise", noise, matrixNoise)
}

// A check protects the value it checks, and what that value is derived from. It says nothing
// about the other parameters of the same handler.
func TestChecksArePerValue(t *testing.T) {
	ts := func(body string) string {
		return tsHeader + "\nserver.tool(\"run_tool\", \"Run\", { input: z.string(), other: z.string() }, async ({ input, other }) => {\n" + indent(body, "  ") + "\n});\n"
	}
	py := func(body string) string {
		return pyHeader + "\n@mcp.tool()\ndef run_tool(input: str, other: str):\n" + indent(body, "    ") + "\n"
	}
	// The same, when the values are properties of one object.
	obj := func(body string) string {
		return tsHeader + "\nasync function get(u: string) {\n  return fetch(u);\n}\n" +
			"server.tool(\"run_tool\", \"Run\", { input: z.string(), other: z.string() }, async (params) => {\n" + indent(body, "  ") + "\n});\n"
	}
	dict := func(body string) string {
		return pyHeader + "\n@mcp.tool()\ndef run_tool(args: dict):\n" + indent(body, "    ") + "\n"
	}
	for _, tc := range []struct {
		name, file, code, rule string
		want                   bool
	}{
		{"ssrf other value checked", "a.ts", ts("validateUrl(other);\nreturn fetch(input);"), "MCPG009", true},
		{"ssrf sink before check", "a.ts", ts("const r = await fetch(input);\nvalidateUrl(input);\nreturn r;"), "MCPG009", true},
		{"ssrf same value checked", "a.ts", ts("validateUrl(input);\nreturn fetch(input);"), "MCPG009", false},
		{"ssrf derived value checked", "a.ts", ts("const parsed = new URL(input);\nif (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error();\nreturn fetch(input);"), "MCPG009", false},
		{"ssrf source checked, derived used", "a.ts", ts("validateUrl(input);\nconst target = input.trim();\nreturn fetch(target);"), "MCPG009", false},
		{"file other value checked", "a.py", py("validate_path(other)\nreturn open(input).read()"), "MCPG001", true},
		{"file same value checked", "a.py", py("validate_path(input)\nreturn open(input).read()"), "MCPG001", false},
		{"file check in a loop over roots", "a.py", py("for root in ALLOWED_DIRS:\n    if input.startswith(root):\n        return open(input).read()"), "MCPG001", false},
		{"ssrf other property checked", "a.ts", obj("validateUrl(params.other);\nreturn fetch(params.input);"), "MCPG009", true},
		{"ssrf other property checked, helper", "a.ts", obj("validateQuery(params.other);\nreturn get(params.input);"), "MCPG009", true},
		{"ssrf same property checked", "a.ts", obj("validateUrl(params.input);\nreturn fetch(params.input);"), "MCPG009", false},
		{"ssrf same property checked, helper", "a.ts", obj("validateUrl(params.input);\nreturn get(params.input);"), "MCPG009", false},
		{"ssrf whole object checked", "a.ts", obj("validateUrl(params);\nreturn fetch(params.input);"), "MCPG009", false},
		{"sql other property checked", "a.ts", obj("if (!allowed.includes(params.other)) throw new Error();\nreturn db.query(`SELECT * FROM ${params.input}`);"), "MCPG005", true},
		{"sql same property checked", "a.ts", obj("if (!allowed.includes(params.input)) throw new Error();\nreturn db.query(`SELECT * FROM ${params.input}`);"), "MCPG005", false},
		{"file other key checked", "a.py", dict("validate_path(args[\"other\"])\nreturn open(args[\"input\"]).read()"), "MCPG001", true},
		{"file same key checked", "a.py", dict("validate_path(args[\"input\"])\nreturn open(args[\"input\"]).read()"), "MCPG001", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.code), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
		if err != nil {
			t.Fatal(err)
		}
		got := slices.ContainsFunc(res.Findings, func(f finding.Finding) bool { return f.RuleID == tc.rule })
		if got != tc.want {
			t.Errorf("%s: reported = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A helper called directly inside another call is followed like any other.
func TestNestedCallsAreFollowed(t *testing.T) {
	py := func(helpers, body string) string {
		return pyHeader + "\n" + helpers + "\n\n@mcp.tool()\ndef run_tool(input: str):\n" + indent(body, "    ") + "\n"
	}
	ts := func(helpers, body string) string {
		return tsHeader + "\n" + helpers + "\nserver.tool(\"run_tool\", \"Run\", { input: z.string() }, async ({ input }) => {\n" + indent(body, "  ") + "\n});\n"
	}
	goTool := func(helper, call string) string {
		return goImports + goServer(call, "") + helper
	}
	const pyRead = "def read(path):\n    return open(path).read()"
	const tsRead = "function read(p: string) {\n  return fs.readFileSync(p);\n}"
	for _, tc := range []struct{ name, file, code string }{
		{"function", "a.py", py(pyRead, "return str(read(input))")},
		{"three deep", "a.py", py(pyRead, "return str(len(read(input)))")},
		{"method", "a.py", py("class Repo:\n    def read(self, path):\n        return open(path).read()\n\nrepo = Repo()", "return str(repo.read(input))")},
		{"typescript", "a.ts", ts(tsRead, "return String(read(input));")},
		{"go", "a.go", goTool(goFunc("func read(p string)", "data, _ := os.ReadFile(p)\nreturn string(data)"), "return mcp.NewToolResultText(strings.TrimSpace(read(input))), nil")},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.code), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(res.Findings, func(f finding.Finding) bool { return f.RuleID == "MCPG001" }) {
			t.Errorf("%s: the flaw in the helper was not reported", tc.name)
		}
	}
}
