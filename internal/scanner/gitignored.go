package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A secret in an env file that git ignores, and never committed, is where secrets are meant to
// be on a developer's machine: still in clear text, but not published.
const ignoredEnvMessage = "Credential found in an env file that git ignores and has never committed: it is not published, but it stays in clear text on this machine."

// lowerIgnoredEnv lowers the severity of the secrets found in such files. It runs after the
// fingerprints are computed, so that a baseline knows the finding either way. Anything git
// cannot confirm (not installed, not a repository, an error) stays as it was.
func lowerIgnoredEnv(fs []finding.Finding) {
	ignored := map[string]bool{}
	for i := range fs {
		fd := &fs[i]
		if fd.RuleID != "MCPG003" || source.DetectLanguage(fd.File) != source.Env {
			continue
		}
		known, ok := ignored[fd.File]
		if !ok {
			known = keptOutOfGit(fd.File)
			ignored[fd.File] = known
		}
		if known {
			fd.Severity, fd.Message = finding.Low, ignoredEnvMessage
		}
	}
}

// keptOutOfGit reports whether git ignores file and no commit ever had it.
func keptOutOfGit(file string) bool {
	dir, name := filepath.Split(filepath.FromSlash(file))
	if dir == "" {
		dir = "."
	}
	// check-ignore fails for a tracked file, whatever .gitignore says.
	if _, err := safeGit(dir, "check-ignore", "-q", "--", name); err != nil {
		return false
	}
	commits, err := safeGit(dir, "--literal-pathspecs", "rev-list", "--all", "--max-count=1", "--", name)
	return err == nil && strings.TrimSpace(commits) == ""
}

// safeGit runs a git command that only reads, in a repository that may be hostile: its
// configuration must not get to run anything.
func safeGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"--no-pager", "-c", "core.fsmonitor=false", "-C", dir}, args...)...)
	for _, kv := range os.Environ() {
		// Set by git hooks, they would point the command at the hook's repository.
		if name, _, _ := strings.Cut(kv, "="); name != "GIT_DIR" && name != "GIT_WORK_TREE" {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	// A partial clone would otherwise fetch, through whatever its remote is configured to run.
	cmd.Env = append(cmd.Env, "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=none")
	out, err := cmd.Output()
	return string(out), err
}
