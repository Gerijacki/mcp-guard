package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Recall benchmark: published advisories for MCP servers, each pinned at the commit just
// before its fix. It answers the question the precision benchmark cannot: how many real
// vulnerabilities does the scanner find? Run with: go run ./tools/accuracy -recall

type recallFile struct {
	Criteria string         `yaml:"criteria"`
	Cases    []recallCase   `yaml:"cases"`
	Excluded []excludedCase `yaml:"excluded"`
}

type recallCase struct {
	Advisory string `yaml:"advisory"`
	Repo     string `yaml:"repo"`
	Commit   string `yaml:"commit"` // last vulnerable commit: the parent of the fix
	Language string `yaml:"language"`
	Rule     string `yaml:"rule"`
	Summary  string `yaml:"summary"`
	// Files are the source files the fix changed.
	Files []string `yaml:"files"`
	// Status is "detected" or "missed".
	Status string `yaml:"status"`
	// Match is the finding a human confirmed to be the advisory's flaw.
	Match *match `yaml:"match,omitempty"`
	// Unrelated are findings of the same rule in the fixed files that are another issue.
	Unrelated []match `yaml:"unrelated,omitempty"`
	Why       string  `yaml:"why,omitempty"` // why a missed case is missed
	// Cause classifies a missed dev case; see causes.
	Cause string `yaml:"cause,omitempty"`
}

// causes is the closed list of reasons a flaw is missed, so that they can be counted and
// the most frequent one worked on first.
var causes = map[string]string{
	"flow-not-followed": "the sink is modelled, but the scanner loses the value on the way to it",
	"sink-not-modelled": "the dangerous operation is one no rule knows",
	"entry-not-found":   "the tool or handler that receives the input is not recognised",
	"flawed-guard":      "the code checks the value, and the check is wrong or incomplete",
	"beyond-static":     "telling the flaw apart needs knowledge the source does not contain",
	"not-exploitable":   "the input cannot carry an attack at this commit",
}

// checkCause reports what is wrong with a case's cause. Holdout cases must have none: a
// cause there means that somebody read the code.
func checkCause(c recallCase) string {
	switch {
	case c.Status != "missed":
		if c.Cause != "" {
			return c.Advisory + ": a detected case has no cause"
		}
	case setOf(c.Repo) == "holdout":
		if c.Cause != "" {
			return c.Advisory + ": holdout cases are not analysed, so they have no cause"
		}
	case c.Cause == "":
		return c.Advisory + ": a missed dev case needs a cause"
	case causes[c.Cause] == "":
		return c.Advisory + ": unknown cause " + strconv.Quote(c.Cause)
	}
	return ""
}

type match struct {
	File string `yaml:"file"`
	Tool string `yaml:"tool,omitempty"`
}

type excludedCase struct {
	Advisory string `yaml:"advisory"`
	Reason   string `yaml:"reason"`
}

// setOf splits the cases in two by repository. Rules may be improved by looking at "dev"
// cases only; "holdout" measures how those improvements generalize.
func setOf(repo string) string {
	if sha256.Sum256([]byte(strings.ToLower(repo)))[0]%2 == 0 {
		return "dev"
	}
	return "holdout"
}

// judge compares the findings of one case against its recorded status. It reports whether
// the case counts as detected, and what is wrong when the record no longer holds.
func judge(c recallCase, fs []found) (bool, string) {
	is := func(f found, m match) bool { return f.Rule == c.Rule && f.File == m.File && f.Tool == m.Tool }
	switch c.Status {
	case "detected":
		if c.Match == nil {
			return false, c.Advisory + ": a detected case needs a match"
		}
		if slices.ContainsFunc(fs, func(f found) bool { return is(f, *c.Match) }) {
			return true, ""
		}
		return false, fmt.Sprintf("%s: no longer detected (%s in %s)", c.Advisory, c.Rule, c.Match.File)
	case "missed":
		if c.Why == "" {
			return false, c.Advisory + ": a missed case needs a why"
		}
		for _, f := range fs {
			if f.Rule == c.Rule && slices.Contains(c.Files, f.File) &&
				!slices.ContainsFunc(c.Unrelated, func(m match) bool { return is(f, m) }) {
				return false, fmt.Sprintf("%s: review this finding and record it as match (status: detected) or unrelated:\n    %s %s:%d tool=%q %s",
					c.Advisory, f.Rule, f.File, f.Line, f.Tool, f.Message)
			}
		}
		return false, ""
	}
	return false, fmt.Sprintf("%s: status must be detected or missed, not %q", c.Advisory, c.Status)
}

type score struct{ hit, total int }

func runRecall(path, workdir, summaryPath string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var rf recallFile
	if err := yaml.Unmarshal(b, &rf); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	scores := map[string]*score{}
	add := func(key string, hit bool) {
		if scores[key] == nil {
			scores[key] = &score{}
		}
		scores[key].total++
		if hit {
			scores[key].hit++
		}
	}
	var failures []string
	byCause := map[string]int{}
	for _, c := range rf.Cases {
		dir := filepath.Join(workdir, strings.ReplaceAll(c.Repo, "/", "_")+"_"+c.Commit[:min(8, len(c.Commit))])
		if err := checkout(dir, "https://github.com/"+c.Repo+".git", c.Commit); err != nil {
			return fmt.Errorf("%s: %s: %w", c.Advisory, c.Repo, err)
		}
		_, fs, err := scan(dir)
		if err != nil {
			return fmt.Errorf("%s: %w", c.Advisory, err)
		}
		hit, problem := judge(c, fs)
		for _, p := range []string{problem, checkCause(c)} {
			if p != "" {
				failures = append(failures, p)
			}
		}
		if c.Cause != "" {
			byCause[c.Cause]++
		}
		for _, key := range []string{"total", "set: " + setOf(c.Repo), "rule: " + c.Rule, "language: " + c.Language} {
			add(key, hit)
		}
		fmt.Printf("%-20s %-8s %-8s %-10s %-40s detected=%v\n", c.Advisory, setOf(c.Repo), c.Rule, c.Language, c.Repo, hit)
	}

	keys := make([]string, 0, len(scores))
	for k := range scores {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var report strings.Builder
	report.WriteString("## mcp-guard recall on published advisories\n\n| Slice | Detected | Cases | Recall |\n|---|---|---|---|\n")
	for _, k := range keys {
		s := scores[k]
		fmt.Fprintf(&report, "| %s | %d | %d | %.0f%% |\n", k, s.hit, s.total, 100*float64(s.hit)/float64(s.total))
		fmt.Printf("  %-22s %d/%d\n", k, s.hit, s.total)
	}
	report.WriteString("\n| Cause of a miss (dev) | Cases |\n|---|---|\n")
	for _, k := range slices.Sorted(maps.Keys(byCause)) {
		fmt.Fprintf(&report, "| %s | %d |\n", k, byCause[k])
		fmt.Printf("  cause: %-20s %d\n", k, byCause[k])
	}
	if summaryPath != "" {
		if err := appendFile(summaryPath, report.String()); err != nil {
			return err
		}
	}
	if len(failures) > 0 {
		return errors.New("recall benchmark:\n" + strings.Join(failures, "\n"))
	}
	return nil
}
