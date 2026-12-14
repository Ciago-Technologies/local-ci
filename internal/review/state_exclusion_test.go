package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Kit Test 7 (5 Dec 2026): .localci/last-review.json and
// .localci/index/index.json entered the review changeset, and
// the model produced meta-findings on the previous review's
// output. LocalCI state files must never be review subjects,
// while the committed team files stay reviewable.
func TestLocalCIStateExcludedFromChangeSet(t *testing.T) {
	for _, p := range []string{
		".localci/last-review.json",
		".localci/index/index.json",
		".localci/index/embeddings.json",
		".localci/history.jsonl",
		".localci/cache/abc123/result.json",
		".localci/fixcache/deadbeef.json",
		".localci-case-12345",
	} {
		if !isLocalCIStatePath(p) {
			t.Errorf("isLocalCIStatePath(%q) = false, want true", p)
		}
		if r := skipReason(FileDiff{Path: p, AddedLines: []AddedLine{{Line: 1, Text: "x"}}}); r == "" {
			t.Errorf("skipReason(%q) = \"\", want a skip reason", p)
		}
	}
	for _, p := range []string{
		".localci/review.yaml",
		".localci/learnings.yaml",
		".localci/quarantine.yaml",
		"main.go",
		"pkg/.localci-notes.md",
	} {
		if isLocalCIStatePath(p) {
			t.Errorf("isLocalCIStatePath(%q) = true, want false", p)
		}
	}
}

// End to end: a working-tree diff carrying state files yields a
// changeset with only the real source file.
func TestBuildChangeSetSkipsStateFiles(t *testing.T) {
	repo := t.TempDir()
	write := func(rel, content string) {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("pricing.go", "package main\n\nfunc Average(total int, count int) int {\n\treturn total / count\n}\n")
	write(".localci/last-review.json", "{\"findings\":[]}\n")
	write(".localci/index/index.json", "{\"symbols\":[]}\n")
	diff := "diff --git a/pricing.go b/pricing.go\n" +
		"--- a/pricing.go\n+++ b/pricing.go\n" +
		"@@ -1,3 +1,3 @@\n package main\n \n-func Average(total int, count int) int {\n+func Average(total int, count int) int { // changed\n" +
		"diff --git a/.localci/last-review.json b/.localci/last-review.json\n" +
		"--- a/.localci/last-review.json\n+++ b/.localci/last-review.json\n" +
		"@@ -1 +1 @@\n-{\"findings\":[1]}\n+{\"findings\":[]}\n" +
		"diff --git a/.localci/index/index.json b/.localci/index/index.json\n" +
		"--- a/.localci/index/index.json\n+++ b/.localci/index/index.json\n" +
		"@@ -1 +1 @@\n-{\"symbols\":[1]}\n+{\"symbols\":[]}\n"
	cs := BuildChangeSet(repo, diff, DefaultConfig())
	if len(cs.Files) != 1 || cs.Files[0].Path != "pricing.go" {
		var paths []string
		for _, f := range cs.Files {
			paths = append(paths, f.Path)
		}
		t.Fatalf("changeset files = %v, want only pricing.go", paths)
	}
	joined := strings.Join(cs.Skipped, "; ")
	if !strings.Contains(joined, ".localci/last-review.json (localci state file)") ||
		!strings.Contains(joined, ".localci/index/index.json (localci state file)") {
		t.Errorf("skipped list does not name state files: %v", cs.Skipped)
	}
}
