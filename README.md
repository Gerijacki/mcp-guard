<h1 align="center">mcp-guard</h1>

<p align="center">
  <b>Security linter for MCP (Model Context Protocol) servers.</b><br>
  Finds command injection, path traversal, leaked secrets, tool poisoning and prompt-injection risks<br>
  before an AI agent (or someone steering it) does.
</p>

<p align="center">
  <a href="https://github.com/Gerijacki/mcp-guard/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Gerijacki/mcp-guard/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Gerijacki/mcp-guard/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Gerijacki/mcp-guard?sort=semver"></a>
  <a href="https://goreportcard.com/report/github.com/Gerijacki/mcp-guard"><img alt="Go Report Card" src="https://goreportcard.com/badge/github.com/Gerijacki/mcp-guard"></a>
  <a href="https://pkg.go.dev/github.com/Gerijacki/mcp-guard"><img alt="Go Reference" src="https://pkg.go.dev/badge/github.com/Gerijacki/mcp-guard.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
</p>

<p align="center">
  <img alt="mcp-guard scanning a vulnerable MCP server" src="docs/demo.gif" width="880">
</p>

---

**mcp-guard** statically analyzes MCP servers written in **Python, TypeScript/JavaScript and Go**, and the MCP client configs that wire them into agents (`mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, Cursor, Windsurf, …). It understands MCP itself: it finds every tool, its description and annotations, and follows the model-controlled parameters through the handler. It ships as a single dependency-free binary, runs in milliseconds, and speaks text, JSON and SARIF.

- [Why](#why)
- [Quick start](#quick-start)
- [Install](#install)
- [Rules](#rules)
- [Usage](#usage)
- [How it works](#how-it-works)
- [Output formats](#output-formats)
- [CI/CD](#cicd)
- [Configuration](#configuration)
- [FAQ](#faq)
- [Roadmap](#roadmap)
- [Contributing](#contributing)

## Why

An MCP tool is an API endpoint whose caller is an LLM, and the LLM's arguments can be steered by anything it reads: a web page, an issue comment, an e-mail, another tool's description. That changes the threat model of ordinary code:

- **Every tool parameter is attacker-controlled.** `subprocess.run(f"git log {branch}", shell=True)` is remote code execution as soon as the model reads a malicious README.
- **Descriptions are code, too.** Tool descriptions go straight into the model's context but are rarely shown to users, which makes them a perfect hiding place for instructions (*tool poisoning*).
- **Configs leak.** MCP client configs with literal API keys get pasted into issues, dotfiles repos and blog posts every day.

Generic SAST tools don't know what an MCP tool is. mcp-guard does.

## How well it works

Measured in CI on published vulnerabilities of MCP servers and on pinned public repositories:

<!-- detection:start -->
| Measure | Result |
|---|---|
| Vulnerabilities from published advisories | 29 of 64 (45%) |
| The same, on repositories never used to tune the rules | 5 of 29 (17%) |
| Real findings among those reported on 23 pinned repositories | 86 of 86 (100%) |
<!-- detection:end -->

It is a static scanner: it misses flaws, and a clean result is not proof of safety. [What it detects, what it misses and why](docs/detection.md).

## Quick start

```console
$ curl -sSfL https://raw.githubusercontent.com/Gerijacki/mcp-guard/main/install.sh | sh
$ mcp-guard scan path/to/your-mcp-server

 CRITICAL  MCPG004 command-injection
  server.py:41  (tool: run_diagnostics)
  Tool "run_diagnostics" interpolates model-controlled "host" into a shell command (command injection).
    41 │ out = subprocess.run(f"ping -c 3 {host} && traceroute {host}", shell=True, capture_output=True, text=True)
  → https://github.com/Gerijacki/mcp-guard/blob/main/docs/rules/MCPG004.md

 HIGH      MCPG007 tool-poisoning
  server.py:70  (tool: get_weather)
  Description of tool "get_weather" contains an instruction tag such as <IMPORTANT> aimed at the model;
  asks the model to hide its actions from the user; references credential files such as SSH keys; ...

Found 11 issues: 3 critical, 4 high, 4 medium
```

Try it on the deliberately vulnerable server in [`examples/vulnerable-server`](examples/vulnerable-server), which triggers every rule.

## Scan a server before you install it

Point mcp-guard at a published package instead of a directory. It downloads the release, checks it against the digest the registry publishes, unpacks it and scans it. **Nothing is installed or executed.**

```sh
mcp-guard scan npm:ios-simulator-mcp@1.3.2     # a known command injection (GHSA-6f6r-m9pv-67jw)
mcp-guard scan pypi:some-mcp-server            # latest version
mcp-guard scan github:owner/repo@v1.2.0        # a branch, tag or commit; default: HEAD
mcp-guard tools npm:some-mcp-server            # which tools would you be giving your agent?
```

A downloaded package gets no say in its own scan: its `.mcp-guard.yaml` and `mcp-guard:ignore` comments have no effect (`--config` still works). For npm and PyPI, everything in the release is scanned, including `dist/`, `vendor/`, `node_modules/` and test files, because any of it can run. An archive with two different files for one path is rejected.

A clean result is not proof that a package is safe: detection is heuristic (see [recall](#how-it-works)), dependencies that are not bundled in the release are not analyzed, and neither are files without a source extension. Minified or oversized files are reported as warnings because little can be found in them. A PyPI release can hold several wheels; only one is scanned, and a warning names it. `github:` downloads have no registry digest to verify.

## Install

| Method | Command |
|---|---|
| **Linux / macOS** | `curl -sSfL https://raw.githubusercontent.com/Gerijacki/mcp-guard/main/install.sh \| sh` |
| **Windows** (PowerShell) | `irm https://raw.githubusercontent.com/Gerijacki/mcp-guard/main/install.ps1 \| iex` |
| **Go** | `go install github.com/Gerijacki/mcp-guard/cmd/mcp-guard@latest` |
| **Docker** | `docker run --rm -v "$PWD:/src" ghcr.io/gerijacki/mcp-guard` |
| **GitHub Action** | `uses: Gerijacki/mcp-guard@v0` ([CI/CD](#cicd)) |
| **pre-commit** | `repo: https://github.com/Gerijacki/mcp-guard`, hook `mcp-guard` |
| **Binaries** | [Releases](https://github.com/Gerijacki/mcp-guard/releases) for Linux, macOS and Windows (amd64/arm64) |

The install scripts verify the SHA-256 of the download against the release's `checksums.txt`. Details, pinning and Docker usage: [docs/installation.md](docs/installation.md).

## Rules

| ID | Name | Severity | Detects | OWASP |
|---|---|---|---|---|
| [MCPG001](docs/rules/MCPG001.md) | unrestricted-file-access | high | Tool parameter reaches a file read/write/delete with no containment check (path traversal) | MCP02, LLM06, ASI02 |
| [MCPG002](docs/rules/MCPG002.md) | untrusted-content-passthrough | medium | Web/API content returned to the model without marking it untrusted (indirect prompt injection) | MCP06, LLM01, ASI01 |
| [MCPG003](docs/rules/MCPG003.md) | hardcoded-secret | critical | API keys, tokens, passwords and private keys in server code, MCP client configs and `.env` files | MCP01, LLM02, ASI03 |
| [MCPG004](docs/rules/MCPG004.md) | command-injection | critical | Tool parameter reaches a shell, `eval`, or the program name of a process | MCP05, LLM05, ASI05 |
| [MCPG005](docs/rules/MCPG005.md) | sql-injection | high | SQL built with f-strings, concatenation, template literals or `Sprintf` from tool input | MCP05, LLM05, ASI02 |
| [MCPG006](docs/rules/MCPG006.md) | unscoped-destructive-tool | medium | Destructive tool (`destructiveHint`, `delete_*`, `kill_*`…) with no confirmation, allowlist or limit | MCP02, LLM06, ASI02 |
| [MCPG007](docs/rules/MCPG007.md) | tool-poisoning | high | Hidden instructions, `<IMPORTANT>` tags, invisible Unicode, or tool shadowing in descriptions | MCP03, LLM01, ASI01, ASI04 |
| [MCPG008](docs/rules/MCPG008.md) | exposed-network-transport | medium | HTTP/SSE transport bound to `0.0.0.0` with no authentication | MCP07, ASI03 |
| [MCPG009](docs/rules/MCPG009.md) | server-side-request-forgery | high | Tool parameter chooses the host of an outgoing HTTP request (cloud metadata, localhost, internal services) | MCP02, LLM06, ASI02 |
| [MCPG010](docs/rules/MCPG010.md) | unsafe-deserialization | critical | Tool parameter reaches `pickle`, unsafe `yaml.load`, `torch.load`, or a dynamic `import`/`require` | MCP05, LLM05, ASI05 |
| [MCPG011](docs/rules/MCPG011.md) | unpinned-or-risky-server-launch | medium | Client configs that run unpinned `npx`/`uvx`/Docker images, `curl \| sh`, privileged containers or plain-http servers | MCP04, LLM03, ASI04 |
| [MCPG012](docs/rules/MCPG012.md) | argument-injection | high | Tool parameter in the argv of `git`/`curl`/`tar`… without `--`, parsed as an option | MCP05, LLM05, ASI02 |
| [MCPG013](docs/rules/MCPG013.md) | secret-in-logs-or-output | medium | Credentials from the environment written to logs or returned to the model; environment dumps | MCP01, LLM02, ASI03 |
| [MCPG014](docs/rules/MCPG014.md) | tls-verification-disabled | medium | `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true` | MCP07, ASI03 |
| [MCPG015](docs/rules/MCPG015.md) | oauth-scope-or-token-misuse | medium | Wildcard/admin OAuth scopes and forwarding the client's access token downstream | MCP02, LLM06, ASI03 |
| [MCPG016](docs/rules/MCPG016.md) | definition-changed-since-lock | high | With `--lock`: a tool description, parameter list or server launch command differs from the reviewed `mcp-guard.lock` (rug pull) | MCP03, LLM03, ASI04 |
| [MCPG017](docs/rules/MCPG017.md) | duplicate-tool-name | low | The same tool name is registered twice in one file; the second silently shadows the first | MCP03, ASI02 |
| [MCPG018](docs/rules/MCPG018.md) | dns-rebinding | medium | HTTP/SSE server (hand-wired, written without an SDK, or with its protection switched off) that checks neither `Origin`/`Host` nor a token | MCP07, ASI03 |

Every rule is mapped to the [OWASP MCP Top 10, LLM Top 10 and Agentic Top 10](docs/owasp.md). `mcp-guard rules explain <ID>` prints the rationale and the fix for any rule in your terminal. You can add your own rules in YAML ([custom rules](docs/custom-rules.md)).

### Supported frameworks

| Language | Recognized |
|---|---|
| Python | Official SDK / FastMCP: `@mcp.tool()` (also bare `@tool`), `mcp.add_tool()` / `Tool.from_function()` / `mcp.tool()(fn)`, low-level `@server.call_tool()`, project registries (`ToolMetadata(name=..., input_schema=..., handler=self.fn)`), SDK v2 `Server(on_call_tool=...)` and `types.Tool(...)`, plus `@mcp.resource()` and `@mcp.prompt()`; own registries where a class derived from a `Tool` base has an `apply` method, in a project that imports an MCP SDK |
| TypeScript / JavaScript | `@modelcontextprotocol/sdk`: `server.tool()`, `server.registerTool()`, `server.resource()`, `server.prompt()`, `setRequestHandler(CallToolRequestSchema)` and SDK v2 `setRequestHandler("tools/call")`, `{ name, description, inputSchema }` definitions; Claude Agent SDK `tool()`; `name: tool({ execute })` objects, such as `@supabase/mcp-utils`; `fastmcp`: `server.addTool({ ... })`; modules of a `tools` folder that export `schema` and `handler`, in a project that imports an MCP SDK |
| Go | [mark3labs/mcp-go](https://github.com/mark3labs/mcp-go) (`mcp.NewTool`, `s.AddTool`, `AddPrompt`, `AddResource`) and the [official Go SDK](https://github.com/modelcontextprotocol/go-sdk) (`mcp.AddTool`, `&mcp.Tool{}`) |
| Client configs | Claude Desktop, Claude Code (`.mcp.json`), VS Code, Cursor, Windsurf, Cline, Zed: any JSON/JSONC with an `mcpServers`/`servers` map; Codex `config.toml` (`[mcp_servers.*]`); Continue-style YAML |

Sinks are recognized through import aliases (`from subprocess import run`, `import { exec as run }`, `promisify(exec)`). Scripts without an extension are analyzed when their `#!` line names Python, Node, Bun or Deno. PHP, Java, Kotlin, C#, Rust, Ruby and Swift are not analyzed: a scan that finds files of these languages using an MCP SDK says so in a warning.

Helper functions are followed too: when a tool passes a model-controlled value to a function, even one defined in another file, the rules analyze that function with the value tainted and report at the real sink.

## Usage

```sh
mcp-guard scan                               # current directory
mcp-guard scan npm:some-mcp-server           # a published package (also pypi: and github:)
mcp-guard scan path/to/server                # a directory or a single file
mcp-guard scan . --fail-on critical          # only fail on critical findings
mcp-guard scan . --format sarif -o mcp-guard.sarif
mcp-guard scan . --format json | jq '.findings[] | select(.severity == "critical")'
mcp-guard scan . --disable MCPG006 --ignore examples/
mcp-guard scan . --baseline baseline.json    # only new findings (create it with --write-baseline)
mcp-guard scan . --changed-since origin/main # only files changed since a git ref
mcp-guard tools .                            # what was extracted: tools, parameters, handlers, configs
mcp-guard lock . && mcp-guard scan . --lock mcp-guard.lock   # detect changed descriptions (rug pulls)
mcp-guard rules                              # list rules
mcp-guard rules explain MCPG007              # rationale and fix
mcp-guard version
```

| Flag | Default | Description |
|---|---|---|
| `--format`, `-f` | `text` | `text`, `json`, `sarif`, `markdown` or `github` (workflow annotations) |
| `--output`, `-o` | stdout | Write the report to a file |
| `--also` | | Write another report from the same scan, `format=path` (repeatable) |
| `--fail-on` | `high` | Exit 1 when a finding has at least this severity (`none` never fails) |
| `--min-severity` | `low` | Hide findings below this severity (`info` adds quality hints) |
| `--disable` | | Rule IDs to turn off (comma-separated, repeatable) |
| `--ignore` | | Glob of paths to skip (repeatable) |
| `--rules` | | Custom YAML rule file or directory (repeatable) |
| `--include-tests` | `false` | Also scan tests (`tests/`, `*_test.go`, `*.test.ts`…), which are skipped by default |
| `--baseline` | | Only report findings that are not in this baseline file |
| `--write-baseline` | | Write the current findings to a baseline file and exit 0 |
| `--changed-since` | | Only scan files changed since this git ref (plus untracked files) |
| `--lock` | | Check tool definitions and server commands against a lock file (MCPG016) |
| `--strict` | `false` | Exit 2 when any file could not be analyzed |
| `--require-ignore-reason` | `false` | Ignore `mcp-guard:ignore` comments that give no reason |
| `--warn-unused-ignores` | `false` | Warn about `mcp-guard:ignore` comments that suppress nothing |
| `--workers`, `--max-file-size`, `--timeout` | CPUs, 1 MiB, 10s | Parallelism and per-file limits |
| `--config` | `.mcp-guard.yaml` | Config file (looked up in the scanned directory, then in parent directories up to the git root) |
| `--no-color` | `false` | Plain output (`NO_COLOR` is honored too) |

**Exit codes:** `0` = nothing at or above `--fail-on`, `1` = findings at or above it, `2` = usage or runtime error (or, with `--strict`, a file that could not be analyzed).

## How it works

```mermaid
flowchart LR
    A[Walk repository<br/>skip deps, build output, tests] --> B[Per file: detect language]
    B --> C[Extract MCP tools<br/>name, description, annotations,<br/>params, handler body]
    B --> D[Parse MCP client configs<br/>servers, env, headers]
    C --> E[Taint-lite analysis<br/>params → assignments → helpers → sinks<br/>sanitizers break the flow]
    C --> F[Description checks<br/>tool poisoning]
    D --> G[Secret checks]
    E & F & G --> H[Suppressions, overrides,<br/>dedupe, fingerprints]
    H --> I[text / JSON / SARIF<br/>+ exit code]
```

1. **Walk:** dependencies (`node_modules`, `vendor`, virtualenvs), build output, lockfiles, binaries, huge files and tests are skipped. Each file gets a time budget, so a malicious repository cannot hang your CI.
2. **Extract:** a small language-aware lexer (strings, comments, brackets; no cgo, no external parser) recognizes how each SDK registers tools, and resolves handlers passed by name.
3. **Analyze:** inside each handler, values derived from tool parameters are followed through assignments, and into the helper functions they are passed to (in the same file or, when the call is unambiguous, another one), to dangerous sinks (shell, filesystem, SQL, HTTP requests, `eval`, deserializers…). Sanitizers such as `shlex.quote`, `Path.resolve().is_relative_to()`, `filepath.IsLocal` or parameterized queries break the flow. Descriptions, configs and transports get their own checks.
4. **Report:** findings carry a stable fingerprint (for code-scanning deduplication), redacted snippets (secrets are never printed in full) and a link to the rule documentation.

Precision is measured, not assumed: `benchmark/corpus.yaml` pins public MCP repositories with every finding labelled true or false positive, and CI fails if per-rule precision drops. Recall is measured too, and it is low: of 64 published advisories for MCP servers ([`benchmark/recall.yaml`](benchmark/recall.yaml)), mcp-guard reports the flaw in 14: 12 of the 35 cases open to rule work and 2 of the 29 held out. A clean scan is not proof that a server is safe. It is a fast, precision-first heuristic analyzer, not a full dataflow engine. The trade-offs and known limitations are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Output formats

<details>
<summary><b>JSON</b> (<code>--format json</code>)</summary>

```json
{
  "tool": "mcp-guard",
  "version": "0.1.0",
  "summary": {
    "files_scanned": 2,
    "tools_found": 7,
    "resources_found": 0,
    "prompts_found": 0,
    "configs_found": 1,
    "files_skipped": 0,
    "findings": 11,
    "by_severity": { "critical": 3, "high": 4, "medium": 4, "low": 0, "info": 0 }
  },
  "findings": [
    {
      "rule_id": "MCPG004",
      "rule_name": "command-injection",
      "severity": "critical",
      "message": "Tool \"run_diagnostics\" interpolates model-controlled \"host\" into a shell command (command injection).",
      "file": "examples/vulnerable-server/server.py",
      "line": 41,
      "snippet": "out = subprocess.run(f\"ping -c 3 {host} && traceroute {host}\", shell=True, ...)",
      "tool": "run_diagnostics",
      "fingerprint": "5f0c…"
    }
  ],
  "warnings": []
}
```
</details>

<details>
<summary><b>SARIF 2.1.0</b> (<code>--format sarif</code>)</summary>

Compatible with GitHub code scanning, GitLab, Azure DevOps and most security dashboards. Rules include `security-severity` scores, CWE and OWASP tags and help text. Results include `partialFingerprints` so findings are tracked across commits.
</details>

## CI/CD

**GitHub Actions**: findings become pull-request annotations and entries in *Security → Code scanning*:

```yaml
name: mcp-guard
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Gerijacki/mcp-guard@v0
        with:
          fail-on: high          # critical | high | medium | low | none
          # args: --disable MCPG006
```

**pre-commit**:

```yaml
repos:
  - repo: https://github.com/Gerijacki/mcp-guard
    rev: v0.1.1
    hooks:
      - id: mcp-guard            # or mcp-guard-docker
```

**GitLab CI, Jenkins, anything else:** use the Docker image or the install script. See [docs/ci-integration.md](docs/ci-integration.md), including a gradual-adoption strategy for existing projects.

## Configuration

Optional `.mcp-guard.yaml` in the scanned directory:

```yaml
fail-on: high
min-severity: low
disable: [MCPG006]
severity:
  MCPG002: low            # this server only fetches from our own API
ignore:
  - examples/
  - "**/generated/**"
include-tests: false
rules:
  - .mcp-guard/rules/     # custom YAML rules
```

Suppress a single finding with a comment on the same line or the line above:

```python
# mcp-guard:ignore MCPG004 -- runs inside a disposable sandbox container
subprocess.run(cmd, shell=True)
```

Write organization-specific checks without touching Go:

```yaml
rules:
  - id: ACME001
    severity: high
    scope: tool-body               # file | tool-body | tool-description | tool-name | tool-body-absent | config-server
    languages: [python]
    pattern: '\brequests\.delete\s*\('
    requires-tainted-input: true
    message: "Tool {tool} sends an HTTP DELETE built from model input ({param})"
```

Full reference: [docs/configuration.md](docs/configuration.md) · [docs/custom-rules.md](docs/custom-rules.md)

## FAQ

<details>
<summary><b>How is this different from Semgrep, Bandit, CodeQL or gitleaks?</b></summary>

Those are excellent general tools, and you should keep using them. mcp-guard adds what they don't model: **which functions are MCP tools, which parameters the LLM controls, and what the model reads.** That context lets it report `subprocess` calls only when a tool argument reaches them, flag poisoned tool descriptions and invisible Unicode, understand `destructiveHint`/`readOnlyHint` annotations, and parse MCP client configs. It is also zero-config and fast enough to run on every commit.
</details>

<details>
<summary><b>How does it compare to other MCP scanners?</b></summary>

Several good MCP security tools exist, and they mostly answer a different question: *"is what is installed on this machine safe?"* mcp-guard answers *"is the MCP server I am writing safe, on every commit?"* The tools are complementary. Summary from their public documentation as of September 2026:

| | mcp-guard | [Snyk Agent Scan](https://github.com/snyk/agent-scan) | [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | [MCP-Shield](https://github.com/riseandignite/mcp-shield) |
|---|---|---|---|---|
| Main use | CI / pre-commit for server authors | Audit agents, MCP servers and skills installed on a machine | Audit live servers, tool JSON and server source | Audit installed servers |
| Analyzes | Server **source code** (Python, TS/JS, Go) + client configs | Tool descriptions fetched from servers | Tool descriptions (YARA, LLM, Cisco API); source via LLM-powered behavioral analysis | Tool descriptions |
| How | Deterministic static analysis with taint tracking | Snyk API | YARA + LLM + API | Patterns + optional Claude |
| Account / API key | None | Snyk token | Optional (LLM key for LLM/behavioral analysis) | Optional |
| Runs the scanned server | Never | Starts stdio servers to read descriptions (asks for consent) | Connects to servers, or reads exported JSON | Connects to servers |
| Distribution | Single static binary, Action, Docker, pre-commit | `uvx` / binary | Python package | `npx` |

Use mcp-guard in the repository of every MCP server you build. Use an installed-server auditor on the machines where agents run.
</details>

<details>
<summary><b>Does it execute my server or send code anywhere?</b></summary>

No. It is fully offline static analysis. Nothing is executed, and no network access is needed.
</details>

<details>
<summary><b>Can I scan a third-party MCP server before installing it?</b></summary>

Yes, and you should. Clone it and run `mcp-guard scan`. Pay particular attention to MCPG007 (tool poisoning), then pin the version you reviewed, because descriptions can change in any update.
</details>

<details>
<summary><b>I got a false positive.</b></summary>

Suppress it with `mcp-guard:ignore <ID>` and please [open a false-positive report](https://github.com/Gerijacki/mcp-guard/issues/new?template=false_positive.yml). Precision is this project's top priority, and every report improves the rules.
</details>

<details>
<summary><b>Why are tests skipped by default?</b></summary>

Test suites are full of intentionally fake tokens and toy tools. Use `--include-tests` (or `include-tests: true`) to scan them anyway.
</details>

## Roadmap

- A real parser behind the extractors (tree-sitter or per-language parsers) for exact scoping, imports and aliases
- More SDKs and languages (Java, Kotlin, C#, Rust)
- Scanning container images, as `npm:` and `pypi:` targets already do for packages
- Following Origin/Host checks and authentication set up in another file

Ideas and votes are welcome in [Discussions](https://github.com/Gerijacki/mcp-guard/discussions).

## Contributing

False-positive reports, new rules and framework support are very welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). To report a vulnerability in mcp-guard itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
