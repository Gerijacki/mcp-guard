package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectionReport(t *testing.T) {
	c := corpus{Repos: []repo{{Name: "a/a", Labels: []label{{Rule: "MCPG001", Label: "tp"}, {Rule: "MCPG001", Label: "fp"}}}}}
	dev, holdout := "", ""
	for _, r := range []string{"a/a", "b/b", "c/c", "d/d", "e/e", "f/f", "g/g", "h/h"} {
		if setOf(r) == "dev" {
			dev = r
		} else {
			holdout = r
		}
	}
	rf := recallFile{Cases: []recallCase{
		{Advisory: "GHSA-hit", Repo: dev, Rule: "MCPG001", Language: "python", Status: "detected"},
		{Advisory: "GHSA-miss", Repo: dev, Rule: "MCPG004", Language: "go", Status: "missed", Cause: "sink-not-modelled"},
		{Advisory: "GHSA-held", Repo: holdout, Rule: "MCPG004", Language: "go", Status: "missed"},
	}}
	doc := detectionDoc(c, rf)
	for _, want := range []string{
		"| Vulnerabilities from published advisories | 1 of 3 (33%) |",
		"| The same, on repositories never used to tune the rules | 0 of 1 (0%) |",
		"| MCPG001 | 1 of 2 (50%) |", // precision: one of two labelled findings is real
		"| python | 1 of 1 (100%) |",
		"sink-not-modelled",
		"GHSA-hit",
		"GHSA-miss",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("report lacks %q:\n%s", want, doc)
		}
	}
	// Held-out misses are counted, never listed: nobody may look into them.
	if strings.Contains(doc, "GHSA-held") {
		t.Error("a held-out miss is named")
	}
}

func TestReplaceBlock(t *testing.T) {
	got, err := replaceBlock("a\n<!-- detection:start -->\nold\n<!-- detection:end -->\nb\n", "new\n")
	if want := "a\n<!-- detection:start -->\nnew\n<!-- detection:end -->\nb\n"; err != nil || got != want {
		t.Errorf("replaceBlock = %q, %v", got, err)
	}
	if _, err := replaceBlock("no markers", "new\n"); err == nil {
		t.Error("expected an error without markers")
	}
}

// The published numbers must be the ones the benchmark files give.
func TestPublishedDetectionNumbersAreCurrent(t *testing.T) {
	root := filepath.Join("..", "..")
	want, err := renderReports(root)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range want {
		got, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(got), "\r\n", "\n") != content {
			t.Errorf("%s is out of date; run: go run ./tools/accuracy -report", path)
		}
	}
}
