# Architecture

mcp-guard is a static analyzer. It never runs the scanned server. The design goals, in order: **low false positives**, **single static binary** (pure Go, no cgo, one dependency: `gopkg.in/yaml.v3`), **fast enough for pre-commit**, and **easy to extend**.

## Pipeline

```
cli ──> config ──> scanner.Scan
                     │ walk files (skip deps, build output, tests, --ignore globs, binaries, >1 MiB)
                     │ phase 1, parallel:  source.NewFile + extract.Extract (tools, funcs, servers)
                     │                      then an index of function definitions across files
                     │                      then, in order: rules that judge a file with what it imports
                     │ phase 2, parallel:  rules[*].Check per file (+ calls into other files noted),
                     │                      suppress  (inline "mcp-guard:ignore" comments)
                     │ phase 3, rounds:    helpers defined in other files, one defining file at a time
                     └ postprocess          severity overrides, min severity, dedupe, fingerprints, sort
                   ──> baseline filter ──> report.Write (text | json | sarif | markdown | github) ──> exit code
```

The three phases make the result independent of scheduling: every decision that could depend on which worker runs first (which tool a shared helper is credited to, which duplicate is dropped) is taken on sorted input. Trees larger than `MaxIndexBytes` (256 MiB) skip the index and run phases 1 and 2 file by file in a streaming fashion. A panic or timeout in an extractor or rule skips only that file, with a warning.

## Packages

| Package | Responsibility |
|---|---|
| `cmd/mcp-guard` | `main`: calls `cli.Run` and exits with its code. |
| `internal/cli` | Subcommands (`scan`, `tools`, `lock`, `rules`, `version`), flag parsing (flags may follow the path), config/flag precedence, `--baseline`, `--changed-since`, exit codes. |
| `internal/config` | `.mcp-guard.yaml` loading (unknown keys rejected), discovery up to the git root, path overrides, rule extensions. |
| `internal/baseline` | Baseline files: accepted findings by fingerprint. |
| `internal/lock` | Lock files: hashes of tool definitions and server launch commands (MCPG016). |
| `internal/fetch` | `npm:`, `pypi:` and `github:` targets: resolve, download, verify the registry digest and unpack into a temporary directory. Archives are hostile input: size and file-count limits, no links, no path outside the destination. |
| `internal/source` | `File` (content, lines, tools, servers), `Tool`, `Language`, and a **small language-aware lexer**: skipping strings/comments, bracket matching, splitting call arguments, parsing string literals (escapes, concatenation, Python prefixes), grouping lines into statements (a multiline conditional is one; the body of a callback given to an unassigned call is read statement by statement). |
| `internal/extract` | Finds MCP tools, resources and prompts per language and SDK, the functions defined in each file (helpers), and servers in MCP client configs (JSON/JSONC, YAML, TOML). |
| `internal/rules` | `Rule` interface, the built-in rules (`mcpgNNN_*.go`), the taint-lite engine (`taint.go`), helper summaries (`helpers.go`), `extend:` support, YAML custom rules. |
| `internal/scanner` | File walking, the three-phase parallel pipeline, the cross-file function index, ignores, suppression comments, post-processing. |
| `internal/report` | Text (colored when stdout is a TTY), JSON, SARIF 2.1.0 (GitHub code scanning compatible), Markdown, GitHub workflow annotations. |
| `internal/finding` | `Finding`, `Severity`, fingerprints, sorting. |

## Tool extraction

`source.Tool` is the central abstraction that makes the rules MCP-aware:

```go
type Tool struct {
    Name, Description string
    ParamDescriptions []string          // shown to the model too
    Params            []string          // identifiers in the handler holding model input
    Annotations       map[string]string // "destructivehint" -> "true"
    Line, DescriptionLine int
    BodyFrom, BodyTo      int           // handler body byte range
    Dispatcher            bool          // low-level call_tool handler
    Kind                  string        // "" tool, "resource" or "prompt"
    FixedParams           []string      // int/float/bool/Literal/enum parameters: validated by the schema, never tainted
    Receiver              string        // the server object it was registered on ("mcp", "server")
}
```

`File.Funcs` lists every function defined in the file (name, parameters, body range). It is what makes helper summaries possible.

| SDK / framework | Recognized patterns |
|---|---|
| Python SDK / FastMCP | `@x.tool(...)` (and bare `@tool`) decorators, `@x.resource(...)`, `@x.prompt()`, `x.add_tool(fn, ...)`, `x.tool(fn, ...)` (also when fn is a wrapped alias of a function of the file), `Tool.from_function(fn)`, low-level `@server.call_tool()` and `Server(on_call_tool=..., on_read_resource=..., on_get_prompt=...)` (dispatchers), and `types.Tool(name=..., description=...)`. A class derived from a base named `Tool` (directly or through other classes) with an `apply` method is a tool too; this is decided once every file is read, and only if the project imports `mcp` or `fastmcp` |
| TypeScript SDK | `server.tool(name, [desc], [schema], handler)`, `server.registerTool(name, config, handler)` (the name and the configuration may be constants of the file; an imported UPPER_CASE constant names the tool after itself), the `resource`/`prompt` variants, `setRequestHandler(CallToolRequestSchema | "tools/call" | "resources/read" | "prompts/get", ...)`, the Claude Agent SDK's `tool(name, desc, schema, handler)`, a same-file registration wrapper (a function that hands its first parameter to `tool`/`registerTool` as the name and uses its last one, the handler), `{ name, description, inputSchema }` objects (with their body when the object also has a schema and a `handler`/`execute` of its own, as in `defineTool({...})`; only the first parameter is model input), fastmcp's `addTool({ ..., execute })`, and object-keyed `name: tool({ ..., execute })` or `name: xxxTool({...})` in files that import an MCP package (not the Vercel AI SDK). A module of a `tools` folder that exports `schema` and `handler` is a tool named after its file, when the project imports an MCP package; the function the handler wraps is what is analyzed |
| mark3labs/mcp-go | `mcp.NewTool(...)` with `WithDescription`/`WithString`/`With*HintAnnotation`, `s.AddTool(tool, handler)`, `AddPrompt`, `AddResource` with inline or named handlers |
| Official Go SDK | `mcp.AddTool(server, &mcp.Tool{Name, Description}, handler)` |
| Constructors of the project (Go) | `XxxTool("name", "description", handler, ...)` (`MustTool`, `NewTool`, `RegisterTool`…) with both texts literal, in a file that mentions MCP. Building is not registering, so these do not count for MCPG017 |

Handlers referenced by name are resolved within the same file. A Python project registry counts when one call gives a `name`, an `input_schema` and a `handler` that names a single function of the file. `Params` excludes framework-injected values (`ctx: Context`, `context.Context`). Registrations are located in the *skeleton* of the file (comments and string contents blanked), so example code inside docstrings or template strings is not mistaken for a tool.

## Taint-lite

Rules that need dataflow (MCPG001, 004, 005, 009, 010, 012 and custom `requires-tainted-input` rules) use `walkTaint` (`internal/rules/taint.go`):

1. The tool's `Params` start as tainted.
2. Statements of the handler body are visited **in order**. Each rule inspects a statement with the current taint set (sink matching).
3. Assignments (`x = ...`, `const {a, b} = ...`, `a, err := ...`, `for x in ...`, `with f() as x`, `d["k"] = ...`, `self.x = ...`, `xs.append(...)`) whose right-hand side mentions a tainted identifier taint the left-hand side, unless the right-hand side calls a rule-specific **sanitizer**, in which case the target becomes clean. A clean overwrite at the top level of the handler (`cmd = "ls"`) also clears the taint; inside a branch it does not, because it may not run. A value read only to be converted to a number or a boolean (`Number(x)`, `int(x)`, `strconv.Atoi(x)`) is not a use of it, for any rule: nothing of its text survives.

Before rules read them, statements are rewritten so that imported aliases use their canonical spelling (`from subprocess import run` → `subprocess.run`, `import { exec as run }` → `exec`), in `internal/source/imports.go`. A name that a function or parameter of the file redefines is left alone.

Identifier matching ignores attribute access, so `os.path` does not match a parameter called `path`.

Guard evidence (a path check, an allowlist, `shlex.quote`) is searched in the handler's *code*: comments and a leading docstring are removed first, so prose such as "validates the path" cannot silence a finding.

### Helper summaries (`internal/rules/helpers.go`)

A tool that hands a tainted value to a helper is analyzed *through* the helper: for each call whose arguments are tainted, a synthetic view of the helper (its body, with the receiving parameters tainted, plus the caller's guard code) is run through the same rules, so the finding lands on the real sink and the tool is shown as `tool (via helper)`. Same-file helpers are resolved directly. A function defined in another file is followed only when exactly one definition of that name exists in the scan and the caller shows it knows that file (an import mentioning the module for Python/TypeScript, the same directory, or for Go an import of its package path as `go.mod` gives it). A call through an imported module (`handlers.run(x)` after `import * as handlers from "./handlers.js"` or a Python `import`), and a name imported from a file that only re-exports it, are resolved by following the import to a path instead of matching names. In Python, `self._api().run(x)` is followed into the class that `_api` is annotated to return, and a bare call to an imported name means the imported function, never a method. A value that was checked in the caller (membership test, regex match, `startswith`…) is not followed. The name of a helper (`validate_x`, `safeWrite`) is not taken as such a check when the helper itself runs a program, touches files or sends requests; one that only checks keeps counting, and so does a function that only builds a value and validates it on the way. Depth is limited to three calls within a file. A call into another file counts double, so a chain that changes file at every step is followed for two calls: going further reported values that the model no longer controlled. Each helper is analyzed once, and one that a shorter chain reaches later is followed further from there, so what is found does not depend on which caller is walked first.

### Known limitations (by design, for now)

- **Name-based resolution:** helpers are matched by name, not by import graph or types. Ambiguous names are skipped, which favors precision over recall. Methods called through other receivers, aliases of local helpers (`from x import f as g`) and dynamic dispatch are not followed. Sink aliases are only resolved for the standard modules listed in `imports.go`.
- **Flow-insensitive to branches:** a check in one `if` branch counts after it (favoring fewer false positives). For MCPG001 and MCPG009 a check covers only the values it names and those derived from the same parameter; fields read from a parameter object are independent. The same holds into helpers: a check in the caller protects the parameters that receive what it checked. So does a sanitizer: what the caller cleaned before the call is clean in the helper, and a tool that cleans its argument does not hide one that does not. A check that names no value from the model still covers the whole handler.
- **Heuristic parsing:** unusual formatting can make extraction miss a tool. JavaScript regular expression literals are told apart from division by what precedes them.
- **Methods on objects:** `object.method(...)` is followed only when the file says which class the object is (`x = Repo()`, `this.repo = new Repo()`, a typed field or parameter) and that class and method are unique. Factories, injected untyped objects and inheritance are not followed.
- **Table lookups:** what an assignment takes from a table that is not tainted (`config = servers[name]`, directly or through a same-file function that only returns such an entry) is not model input: the model picks the entry, not what is in it.
- **Go handlers and packages:** besides registrations, any function taking an SDK request type and returning its result type is analyzed as a handler (by the data-flow rules only). A call into another directory is followed when the file imports that package and the function name is unique.
- **Imports for hand-written servers:** MCPG018 judges the HTTP handler of a server without an SDK together with the project files it imports (`rules.ImportRule`, three levels, resolved by path). Path aliases are not resolved, and then nothing is reported.
- **No cross-file config for MCPG008:** auth configured in another module is not seen.
- **Static descriptions only:** a description built at runtime (f-strings, constants from another module) is invisible to MCPG007 and MCPG016.

The planned upgrade path is a proper AST (tree-sitter via a pure-Go runtime, or per-language parsers) behind the same `extract` → `Tool` interface, so rules would not need to change.

## Published packages

`scan npm:…` and `pypi:…` differ from a directory scan (`scanner.Options`): `Published` skips no directory or test file and warns about minified, oversized or binary files; `NoSuppressions` ignores inline suppressions; `DisplayRoot` replaces the temporary directory with `npm/<name>@<version>`, which keeps paths, fingerprints and baselines stable. `internal/fetch` extracts what an installer would write (the wrapping directory of a tarball stripped, any non-directory entry as a file), rejects two different contents for one path, and renames names that Windows cannot hold so results match across platforms. The CLI does not discover a config file inside downloaded content. Compiled TypeScript is handled by rewriting CommonJS call forms (`(0, child_process_1.exec)(x)`) before rules see them (`internal/source/imports.go`).

## Adding a built-in rule

1. Create `internal/rules/mcpgNNN_<name>.go` implementing `Rule` (`Meta()` + `Check()`), and register it in `Builtin()` in `rules.go`. A taint-based rule should also implement `ToolChecker` (`CheckTools`) and iterate `taintBodies(f)` so that helper summaries apply, and add a cheap `containsAny` pre-filter at the top of `Check`.
2. Add fixtures under `testdata/rules/MCPGNNN/{vulnerable,safe}/`, ideally one per language, and pin the expected counts in `wantCounts` in `rules_test.go`.
3. Add `docs/rules/MCPGNNN.md` and a row in the README rules table.
4. Run `go run ./tools/accuracy` (the pinned real-world corpus in `benchmark/corpus.yaml`) and review any change in findings before updating the expectations with `-update`.

## Quality gates

| Gate | Where | Catches |
|---|---|---|
| Fixture tests | `internal/rules/rules_test.go` | exact finding counts per vulnerable/safe fixture |
| Metamorphic tests | `internal/rules/metamorphic_test.go` | findings that change under comments, blank lines, CRLF or renamed parameters; non-idempotent rules |
| Golden files | `internal/extract` and `internal/report` (`-update` to refresh) | any change in what is extracted or in the text/JSON/SARIF/Markdown/GitHub output; SARIF conformance is checked structurally |
| End-to-end | `cmd/mcp-guard/main_test.go` | the built binary: exit codes, every rule firing on the example server, the repo scanning clean |
| Accuracy benchmark | `tools/accuracy`, `benchmark/corpus.yaml`, CI job `accuracy` | new false positives or lost detections on real MCP repositories at pinned commits; every finding is labelled tp/fp and the per-rule precision is gated |
| Recall benchmark | `tools/accuracy -recall`, `benchmark/recall.yaml` | lost detections of published MCP vulnerabilities; `dev` cases guide changes, `holdout` cases measure whether they generalize |
| SDK drift canary | `.github/workflows/canary.yml` (weekly) | SDKs changing their registration API (extracted tools drop on default branches), a broken published Action |
| Fuzzing | `FuzzAnalyze`, CI job `fuzz` | panics, invalid positions, non-idempotent rules, and findings that change when a comment line is added |
| Pathological inputs | `TestPathologicalInputs` | super-linear behavior on 1 MiB adversarial files |
| Per-file time budget and panic recovery | `scanner.Options.FileTimeout` | anything the above missed: the file is skipped with a warning (and `--strict` can turn that into a failure) |

`TestDetectionMatrix` (`internal/scanner/matrix_test.go`) crosses vulnerability classes with the ways a parameter reaches a sink in each language, as vulnerable and safe twins. Its lists of gaps and noisy cells are the work list: a cell that starts passing has to be removed from them.

## Output stability

- `Finding.Fingerprint` hashes rule, file, tool, snippet and message (not the line number), so it survives unrelated edits; identical findings repeated in one file get an occurrence index. It is exported as SARIF `partialFingerprints` and used by baselines.
- The JSON field names and SARIF rule IDs are part of the public interface: changing them is a breaking change.
