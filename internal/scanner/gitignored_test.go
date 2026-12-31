package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/finding"
	"github.com/Gerijacki/mcp-guard/internal/rules"
)

// An env file that git ignores is the right place for a secret on a developer's machine. One
// that is, or was, in the repository is a leak.
func TestEnvFileKeptOutOfGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	// Built at run time so that secret scanners do not see a token here.
	env := "API_TOKEN=" + "q7Rt2mXa9LpZ4vNc8KdWy3Hb" + "\n"

	write := func(t *testing.T, dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		base := []string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}
		if out, err := exec.Command("git", append(base, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	scan := func(t *testing.T, root string, opts Options) finding.Finding {
		t.Helper()
		opts.Root, opts.Rules = root, rules.Builtin()
		res, err := Scan(opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 1 {
			t.Fatalf("got %d findings, want 1: %v", len(res.Findings), res.Findings)
		}
		return res.Findings[0]
	}
	repo := func(t *testing.T) string {
		dir := t.TempDir()
		git(t, dir, "init", "-q")
		write(t, dir, ".env", env)
		return dir
	}

	tests := []struct {
		name    string
		prepare func(t *testing.T, dir string)
		want    finding.Severity
	}{
		{"not ignored", func(*testing.T, string) {}, finding.High},
		{"ignored", func(t *testing.T, dir string) { write(t, dir, ".gitignore", ".env\n") }, finding.Low},
		{"ignored but tracked", func(t *testing.T, dir string) {
			write(t, dir, ".gitignore", ".env\n")
			git(t, dir, "add", "-f", ".env")
		}, finding.High},
		{"committed once and then ignored", func(t *testing.T, dir string) {
			git(t, dir, "add", ".env")
			git(t, dir, "commit", "-qm", "oops")
			git(t, dir, "rm", "-q", "--cached", ".env")
			write(t, dir, ".gitignore", ".env\n")
			git(t, dir, "add", ".gitignore")
			git(t, dir, "commit", "-qm", "ignore it")
		}, finding.High},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := repo(t)
			tt.prepare(t, dir)
			fd := scan(t, dir, Options{})
			if fd.Severity != tt.want {
				t.Errorf("severity %v, want %v (%s)", fd.Severity, tt.want, fd.Message)
			}
			if tt.want == finding.Low && !strings.Contains(fd.Message, "git ignores") {
				t.Errorf("message does not say why: %s", fd.Message)
			}
		})
	}

	t.Run("same fingerprint as before it was ignored", func(t *testing.T) {
		dir := repo(t)
		before := scan(t, dir, Options{})
		write(t, dir, ".gitignore", ".env\n")
		if after := scan(t, dir, Options{}); after.Fingerprint != before.Fingerprint {
			t.Errorf("fingerprint changed: a baseline would report it again")
		}
	})
	t.Run("severity override wins", func(t *testing.T) {
		dir := repo(t)
		write(t, dir, ".gitignore", ".env\n")
		fd := scan(t, dir, Options{SeverityOverrides: map[string]finding.Severity{"MCPG003": finding.Critical}})
		if fd.Severity != finding.Critical {
			t.Errorf("severity %v, want critical", fd.Severity)
		}
	})
	// The scanned repository may be hostile, and its git configuration can name programs.
	t.Run("repository configuration runs nothing", func(t *testing.T) {
		dir := repo(t)
		write(t, dir, ".gitignore", ".env\n")
		git(t, dir, "add", ".gitignore")
		git(t, dir, "commit", "-qm", "ignore")
		marker := filepath.ToSlash(filepath.Join(t.TempDir(), "ran"))
		git(t, dir, "config", "core.fsmonitor", "echo x > '"+marker+"' #")
		scan(t, dir, Options{})
		if _, err := os.Stat(marker); err == nil {
			t.Error("scanning ran a program named in the repository's git configuration")
		}
	})
}
