# MCPG012: argument-injection

**Default severity:** high · **CWE:** [CWE-88](https://cwe.mitre.org/data/definitions/88.html) · **OWASP:** [MCP05, LLM05, ASI02](../owasp.md)

Avoiding the shell is not enough. A model-controlled value in the argument list of `git`, `curl`, `tar`, `find`, `ssh`… is parsed as an option when it starts with `-`: `--output=/etc/cron.d/x`, `-c core.sshCommand=…`, `--upload-pack=…`. This is the bug class behind several MCP server CVEs.

## Vulnerable

```python
@mcp.tool()
def git_diff(target: str) -> str:
    return subprocess.run(["git", "diff", target], capture_output=True, text=True).stdout
```

## Fixed

```python
@mcp.tool()
def git_diff(target: str) -> str:
    return subprocess.run(["git", "diff", "--", target], capture_output=True, text=True).stdout
```

Put `--` before user-supplied positionals, reject values that start with `-`, or validate against a pattern or allowlist.

## How it is detected

A tainted element in the argv of `subprocess`, `child_process.spawn/execFile` or `exec.Command` where the program is a known option-heavy CLI and no `--` precedes the element. A list built before the call is followed too (`append`, `extend`, `push`, `+=`, Go's `append`), including a `--` added to it. So is one passed to a helper that runs the program. A value joined to its flag, such as `--since={since}`, is not reported. Nor is the value of a flag that always takes one (`docker -t`, `--tag`, `--platform`). A handler that rejects a leading `-`, matches values against a regular expression or checks them against an allowlist is skipped. Calls with `shell=True` belong to [MCPG004](MCPG004.md).

## Not reported

A handler that validates a git ref or branch name with a `validate_*` helper. Nor is one that checks the argument list itself with a helper such as `assertSafeArgv` or `validate_flags`.
