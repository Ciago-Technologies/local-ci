package review

import (
	"context"
	"strings"
	"testing"
)

// Kit Test 7 re-run (5 Dec 2026, v0.14.1): changeset clean but
// no findings — risk tier trivial, only 2 context snippets, the
// caller (cart.go passing len(prices)) never retrieved, and no
// deterministic rule fired on the removed divide guard. Root
// causes: ChangedSymbols only counted added lines (a pure
// removal changes no symbol), callers could be crowded out of
// the context budget, tiering counted added lines only, and no
// rule covered a removed zero-guard.

var t7Files = map[string]string{
	"pricing.go": `package main

func Average(total int, count int) int {
	return total / count
}
`,
	"cart.go": `package main

func CartAverage(prices []int) int {
	total := 0
	for _, p := range prices {
		total += p
	}
	return Average(total, len(prices))
}
`,
}

func t7FileDiff() FileDiff {
	return FileDiff{
		Path:    "pricing.go",
		Content: t7Files["pricing.go"],
		RemovedLines: []RemovedLine{
			{Line: 4, Text: "\tif count == 0 {", NewLineHint: 4},
			{Line: 5, Text: "\t\treturn 0", NewLineHint: 4},
			{Line: 6, Text: "\t}", NewLineHint: 4},
		},
		Removed: 3,
	}
}

func TestChangedSymbolsIncludesPureRemoval(t *testing.T) {
	cfg := DefaultConfig()
	ix := BuildIndexFromContents(t7Files, cfg)
	syms := ix.ChangedSymbols(t7FileDiff())
	found := false
	for _, s := range syms {
		if s.Name == "Average" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Average must be a changed symbol for a pure guard removal: %+v", syms)
	}
}

func TestRetrieveContextCallerSurvivesBudget(t *testing.T) {
	for _, budget := range []int{2000, 400} {
		cfg := DefaultConfig()
		cfg.Tier = ModelTierSmall
		cfg.Context.TokenBudget = budget
		ix := BuildIndexFromContents(t7Files, cfg)
		fd := t7FileDiff()
		chunks := ChunkFile(fd, cfg.Tier)
		if len(chunks) == 0 {
			t.Fatal("removal chunk missing")
		}
		block := RetrieveContext(context.Background(), ix, fd, chunks[0], cfg, nil, nil)
		files := map[string]bool{}
		for _, f := range block.Files {
			files[f] = true
		}
		if !files["cart.go"] {
			t.Fatalf("budget %d: caller cart.go missing from context: %v\n%s", budget, block.Files, block.Text)
		}
		if !strings.Contains(block.Text, "calls Average") || !strings.Contains(block.Text, "len(prices)") {
			t.Fatalf("budget %d: caller call line missing:\n%s", budget, block.Text)
		}
	}
}

func TestGuardRemovalEscalatesTier(t *testing.T) {
	diff := "diff --git a/pricing.go b/pricing.go\n--- a/pricing.go\n+++ b/pricing.go\n@@ -1,8 +1,5 @@\n package main\n \n func Average(total int, count int) int {\n-\tif count == 0 {\n-\t\treturn 0\n-\t}\n \treturn total / count\n }\n"
	cs := BuildChangeSetFromFiles(diff, t7Files, DefaultConfig())
	if cs.Tier == TierTrivial {
		t.Fatalf("guard removal must escalate past trivial, got %s", cs.Tier)
	}
	// A non-guard removal stays trivial.
	commentDiff := "diff --git a/pricing.go b/pricing.go\n--- a/pricing.go\n+++ b/pricing.go\n@@ -1,6 +1,5 @@\n package main\n \n-// Average computes the mean.\n func Average(total int, count int) int {\n \treturn total / count\n }\n"
	cs2 := BuildChangeSetFromFiles(commentDiff, t7Files, DefaultConfig())
	if cs2.Tier != TierTrivial {
		t.Fatalf("comment removal should stay trivial, got %s", cs2.Tier)
	}
}

func TestDivisionGuardRemovedRule(t *testing.T) {
	findings := divisionGuardRemovedFindings(t7FileDiff())
	if len(findings) != 1 {
		t.Fatalf("want 1 division-guard finding, got %+v", findings)
	}
	f := findings[0]
	if f.Source != "rule:logic/division-guard-removed" || f.Line != 4 || f.Category != "logic" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Evidence, "total / count") {
		t.Fatalf("evidence must quote the division line: %q", f.Evidence)
	}

	// Guard retained in the new file: no finding even though a
	// guard-shaped line was removed elsewhere in the function.
	kept := t7FileDiff()
	kept.Content = "package main\n\nfunc Average(total int, count int) int {\n\tif count == 0 {\n\t\treturn 0\n\t}\n\treturn total / count\n}\n"
	if got := divisionGuardRemovedFindings(kept); len(got) != 0 {
		t.Fatalf("retained guard must suppress: %+v", got)
	}

	// Division with no removed guard: no finding (precision).
	plain := FileDiff{Path: "pricing.go", Content: t7Files["pricing.go"]}
	if got := divisionGuardRemovedFindings(plain); len(got) != 0 {
		t.Fatalf("no removed guard must not fire: %+v", got)
	}

	// Modulo with a len() divisor and a removed len guard.
	mod := FileDiff{
		Path:    "pick.go",
		Content: "package main\n\nfunc Pick(xs []int, i int) int {\n\treturn i % len(xs)\n}\n",
		RemovedLines: []RemovedLine{
			{Line: 4, Text: "\tif len(xs) == 0 {", NewLineHint: 4},
			{Line: 5, Text: "\t\treturn 0", NewLineHint: 4},
			{Line: 6, Text: "\t}", NewLineHint: 4},
		},
		Removed: 3,
	}
	got := divisionGuardRemovedFindings(mod)
	if len(got) != 1 || !strings.Contains(got[0].Title, "modulo") {
		t.Fatalf("len() modulo guard removal must fire: %+v", got)
	}
}
