package main

import (
	"strings"
	"testing"
)

func TestJudgeCase(t *testing.T) {
	hit := found{Rule: "MCPG004", File: "src/a.ts", Tool: "run"}
	other := found{Rule: "MCPG004", File: "src/a.ts", Tool: "other"}
	wrongRule := found{Rule: "MCPG001", File: "src/a.ts", Tool: "run"}
	base := recallCase{Advisory: "GHSA-x", Rule: "MCPG004", Files: []string{"src/a.ts"}}

	with := func(f func(c *recallCase)) recallCase { c := base; f(&c); return c }
	detected := with(func(c *recallCase) { c.Status, c.Match = "detected", &match{File: "src/a.ts", Tool: "run"} })
	missed := with(func(c *recallCase) { c.Status, c.Why = "missed", "reason" })

	cases := []struct {
		name     string
		c        recallCase
		fs       []found
		hit      bool
		wantProb string
	}{
		{"detected stays", detected, []found{hit}, true, ""},
		{"detection lost", detected, []found{other}, false, "no longer detected"},
		{"missed stays", missed, []found{wrongRule}, false, ""},
		{"missed now reported", missed, []found{hit}, false, "review"},
		{"reviewed as unrelated", with(func(c *recallCase) {
			c.Status, c.Why, c.Unrelated = "missed", "reason", []match{{File: "src/a.ts", Tool: "run"}}
		}), []found{hit}, false, ""},
		{"missed needs a reason", with(func(c *recallCase) { c.Status = "missed" }), nil, false, "why"},
		{"unknown status", base, nil, false, "status"},
	}
	for _, c := range cases {
		hit, prob := judge(c.c, c.fs)
		if hit != c.hit || (c.wantProb == "") != (prob == "") || !strings.Contains(prob, c.wantProb) {
			t.Errorf("%s: judge = (%v, %q), want (%v, %q)", c.name, hit, prob, c.hit, c.wantProb)
		}
	}
}

func TestRecallSet(t *testing.T) {
	// The split is by repository so that two advisories of one code base cannot end up on
	// both sides of it.
	if setOf("owner/repo") != setOf("Owner/Repo") {
		t.Error("the split must not depend on letter case")
	}
	seen := map[string]bool{}
	for _, r := range []string{"a/a", "b/b", "c/c", "d/d", "e/e", "f/f", "g/g", "h/h"} {
		seen[setOf(r)] = true
	}
	if !seen["dev"] || !seen["holdout"] {
		t.Errorf("expected both sets, got %v", seen)
	}
}
