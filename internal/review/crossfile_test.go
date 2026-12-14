package review

import (
	"strings"
	"testing"
)

// crossFileFixture builds an index + changeset for cross-file tests.
func crossFileFixture(files map[string]string, diffs []FileDiff) (ChangeSet, *Index) {
	ix := BuildIndexFromContents(files, DefaultConfig())
	cs := ChangeSet{Files: diffs}
	for _, fd := range diffs {
		cs.TotalAdded += len(fd.AddedLines)
	}
	return cs, ix
}

func addedAll(content string) []AddedLine {
	var out []AddedLine
	for i, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		out = append(out, AddedLine{Line: i + 1, Text: l})
	}
	return out
}

const (
	cfStoreBase = "package store\n\nfunc Save(id string) error { return nil }\n"
	cfStoreNew  = "package store\n\nfunc Save(id string, data []byte) error { return nil }\n"
	cfCaller    = "package main\n\nimport \"example.com/x/store\"\n\nfunc main() { _ = store.Save(\"a\") }\n"
)

func TestCrossFileSignatureChange(t *testing.T) {
	files := map[string]string{"store.go": cfStoreNew, "main.go": cfCaller}
	fd := FileDiff{Path: "store.go", Content: cfStoreNew,
		AddedLines: []AddedLine{{Line: 3, Text: "func Save(id string, data []byte) error { return nil }"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"store.go": cfStoreBase})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %+v", findings)
	}
	f := findings[0]
	if f.Source != "rule:cross-file/signature-change" || f.File != "store.go" || f.Line != 3 {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Title, "main.go:5") {
		t.Fatalf("title should name stale caller: %q", f.Title)
	}
	if f.ContextOnly {
		t.Fatal("finding on an added line must not be ContextOnly")
	}
}

func TestCrossFileSignatureChangeCallerUpdated(t *testing.T) {
	updatedCaller := "package main\n\nimport \"example.com/x/store\"\n\nfunc main() { _ = store.Save(\"a\", nil) }\n"
	files := map[string]string{"store.go": cfStoreNew, "main.go": updatedCaller}
	fd := FileDiff{Path: "store.go", Content: cfStoreNew,
		AddedLines: []AddedLine{{Line: 3, Text: "func Save(id string, data []byte) error { return nil }"}}}
	callerFD := FileDiff{Path: "main.go", Content: updatedCaller,
		AddedLines: []AddedLine{{Line: 5, Text: "func main() { _ = store.Save(\"a\", nil) }"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd, callerFD})
	findings := RunCrossFileRules(cs, ix, map[string]string{"store.go": cfStoreBase})
	for _, f := range findings {
		if f.Source == "rule:cross-file/signature-change" {
			t.Fatalf("updated caller must not be flagged: %+v", f)
		}
	}
}

func TestCrossFileSignatureVariadicCompatible(t *testing.T) {
	variadic := "package store\n\nfunc Save(id string, opts ...string) error { return nil }\n"
	files := map[string]string{"store.go": variadic, "main.go": cfCaller}
	fd := FileDiff{Path: "store.go", Content: variadic,
		AddedLines: []AddedLine{{Line: 3, Text: "func Save(id string, opts ...string) error { return nil }"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"store.go": cfStoreBase})
	for _, f := range findings {
		if f.Source == "rule:cross-file/signature-change" {
			t.Fatalf("variadic-append is source-compatible, must not flag: %+v", f)
		}
	}
}

func TestCrossFileSignatureUnexportedIgnored(t *testing.T) {
	base := "package store\n\nfunc save(id string) error { return nil }\n"
	newC := "package store\n\nfunc save(id string, data []byte) error { return nil }\n\nfunc Run() { _ = save(\"a\") }\n"
	files := map[string]string{"store.go": newC}
	fd := FileDiff{Path: "store.go", Content: newC,
		AddedLines: []AddedLine{{Line: 3, Text: "func save(id string, data []byte) error { return nil }"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"store.go": base})
	for _, f := range findings {
		if f.Source == "rule:cross-file/signature-change" {
			t.Fatalf("unexported signature change must not flag: %+v", f)
		}
	}
}

const (
	cfLibBase   = "package lib\n\nfunc Old() {}\n\nfunc New() {}\n"
	cfLibNew    = "package lib\n\nfunc New() {}\n"
	cfLibCaller = "package main\n\nimport \"example.com/x/lib\"\n\nfunc main() { lib.Old() }\n"
)

func TestCrossFileRemovedSymbol(t *testing.T) {
	files := map[string]string{"lib.go": cfLibNew, "main.go": cfLibCaller}
	fd := FileDiff{Path: "lib.go", Content: cfLibNew,
		AddedLines: []AddedLine{{Line: 3, Text: "func New() {}"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"lib.go": cfLibBase})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %+v", findings)
	}
	f := findings[0]
	if f.Source != "rule:cross-file/removed-symbol" || f.File != "main.go" || f.Line != 5 {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !f.ContextOnly {
		t.Fatal("caller-anchored finding outside the diff must be ContextOnly")
	}
	if !strings.Contains(f.Evidence, "lib.Old()") {
		t.Fatalf("evidence: %q", f.Evidence)
	}
}

func TestCrossFileRemovedSymbolMovedNotFlagged(t *testing.T) {
	files := map[string]string{
		"lib.go":   cfLibNew,
		"other.go": "package lib\n\nfunc Old() {}\n",
		"main.go":  cfLibCaller,
	}
	fd := FileDiff{Path: "lib.go", Content: cfLibNew,
		AddedLines: []AddedLine{{Line: 3, Text: "func New() {}"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"lib.go": cfLibBase})
	for _, f := range findings {
		if f.Source == "rule:cross-file/removed-symbol" {
			t.Fatalf("moved symbol must not be flagged: %+v", f)
		}
	}
}

func TestCrossFileRemovedSymbolDeletedFile(t *testing.T) {
	files := map[string]string{"main.go": cfLibCaller}
	cs, ix := crossFileFixture(files, nil)
	cs.DeletedFiles = []string{"lib.go"}
	findings := RunCrossFileRules(cs, ix, map[string]string{"lib.go": cfLibBase})
	found := 0
	for _, f := range findings {
		if f.Source == "rule:cross-file/removed-symbol" {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("deleted file's referenced symbol must flag once (Old), got %+v", findings)
	}
}

func TestCrossFileMissingTestUpdate(t *testing.T) {
	files := map[string]string{
		"store.go":      cfStoreNew,
		"store_test.go": "package store\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {}\n",
	}
	fd := FileDiff{Path: "store.go", Content: cfStoreNew, AddedLines: addedAll(cfStoreNew)}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, nil)
	if len(findings) != 1 || findings[0].Source != "rule:cross-file/missing-test-update" {
		t.Fatalf("want 1 missing-test-update, got %+v", findings)
	}
	if findings[0].Severity != SeverityInfo {
		t.Fatalf("must be info severity: %+v", findings[0])
	}

	// Test file updated in the same change: no finding.
	testFD := FileDiff{Path: "store_test.go", Content: files["store_test.go"],
		AddedLines: []AddedLine{{Line: 5, Text: "func TestSave(t *testing.T) {}"}}}
	cs2, ix2 := crossFileFixture(files, []FileDiff{fd, testFD})
	for _, f := range RunCrossFileRules(cs2, ix2, nil) {
		if f.Source == "rule:cross-file/missing-test-update" {
			t.Fatalf("updated test must not flag: %+v", f)
		}
	}
}

func TestCompatibleSignature(t *testing.T) {
	if !compatibleSignature("(string) error", "(string, ...Option) error") {
		t.Fatal("variadic append should be compatible")
	}
	if compatibleSignature("(string) error", "(string, []byte) error") {
		t.Fatal("new required param is incompatible")
	}
	if compatibleSignature("(string) error", "(string) (int, error)") {
		t.Fatal("changed results are incompatible")
	}
	if compatibleSignature("(string, int) error", "(string) error") {
		t.Fatal("removed param is incompatible")
	}
}
