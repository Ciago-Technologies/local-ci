package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Precision hardening (v0.16.1): regression tests for the four
// false-positive / recall defects the AACR-Bench leg of the
// CodeRabbit comparison measured on real PRs
// (files/coderabbit-comparison-2026-12-10/aacr/aacr-findings.md):
// secret-rule FPs on test fixtures and docstrings, duplicate
// per-line secret findings, security-removal FPs on benign
// refactors, and working-tree review missing untracked files.
// Plus the ignored-error FP on a void Close() from the same leg.

func secretFindings(fs []Finding) []Finding  { return catsOf(fs)["hardcoded-secret"] }
func removalFindings(fs []Finding) []Finding { return catsOf(fs)["security-removal"] }

// --- Defect 1: secret FPs on fixtures/docstrings ---------------------

func TestSecretTrivialValueInTestFixtureSuppressed(t *testing.T) {
	// gofr#1355 shape: Password: "password" repeated in a Go test
	// table (mongo_test.go) — dummy credential, must not fire.
	fd := FileDiff{Path: "pkg/gofr/datasource/mongo/mongo_test.go"}
	for _, ln := range []int{51, 73, 85, 97} {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: ln, Text: "\t\t\tPassword: \"password\","})
	}
	if got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 0 {
		t.Fatalf("trivial fixture secret fired %d times: %v", len(got), got)
	}
}

func TestSecretTrivialValueInProdDowngradedNotSuppressed(t *testing.T) {
	// The same trivial value in production code is still a (weak)
	// hardcoded credential: fire, but at warning, not critical.
	fd := FileDiff{Path: "config.go", AddedLines: []AddedLine{{Line: 3, Text: "\tPassword: \"password\","}}}
	got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}}))
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("prod trivial secret: want 1 warning, got %v", got)
	}
}

func TestSecretHighEntropyInTestFileStillFires(t *testing.T) {
	// Precision boundary: a real-looking high-entropy secret in a
	// test file must still fire (warning, per test-path weighting).
	fd := FileDiff{Path: "x_test.go", AddedLines: []AddedLine{{Line: 1, Text: `api_key = "Xk9mQ2vR8pL5nW3zB7"`}}}
	got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}}))
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("high-entropy test secret: want 1 warning, got %v", got)
	}
	fd = FileDiff{Path: "config.go", AddedLines: []AddedLine{{Line: 1, Text: `api_key = "Xk9mQ2vR8pL5nW3zB7"`}}}
	got = secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}}))
	if len(got) != 1 || got[0].Severity != SeverityCritical {
		t.Fatalf("high-entropy prod secret: want 1 critical, got %v", got)
	}
}

func TestSecretDocstringProseSuppressed(t *testing.T) {
	// vllm#17425 shape: a Python docstring line describing a token
	// parameter ("HTTP bearer authorization") is prose, not a
	// credential.
	content := "class ModelConfig:\n    \"\"\"Model configuration.\n\n    hf_token: The token to use as HTTP bearer authorization for remote files.\n    \"\"\"\n"
	fd := FileDiff{Path: "vllm/config.py", Content: content,
		AddedLines: []AddedLine{{Line: 4, Text: "    hf_token: The token to use as HTTP bearer authorization for remote files."}}}
	if got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 0 {
		t.Fatalf("docstring prose fired: %v", got)
	}
}

func TestSecretRealKeyInDocstringStillFires(t *testing.T) {
	// A real-format key pasted into a docstring is still a leak.
	key := "AKIA" + "Q7X2M9P4K8R3T6W1"
	content := "def f():\n    \"\"\"Example key: " + key + " for docs.\"\"\"\n    return 1\n"
	fd := FileDiff{Path: "x.py", Content: content,
		AddedLines: []AddedLine{{Line: 2, Text: "    \"\"\"Example key: " + key + " for docs.\"\"\""}}}
	if got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 1 {
		t.Fatalf("real key in docstring: want 1 finding, got %v", got)
	}
}

func TestSecretBlockCommentFixtureSuppressed(t *testing.T) {
	content := "package x\n\n/*\nExample:\n  api_key = \"password123\"\n*/\nfunc F() {}\n"
	fd := FileDiff{Path: "x.go", Content: content,
		AddedLines: []AddedLine{{Line: 5, Text: "  api_key = \"password123\""}}}
	if got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 0 {
		t.Fatalf("block-comment fixture secret fired: %v", got)
	}
}

// --- Defect 2: duplicate findings ------------------------------------

func TestSecretSameValueDedupedPerFile(t *testing.T) {
	fd := FileDiff{Path: "config.go"}
	for _, ln := range []int{3, 7, 11} {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: ln, Text: `api_key = "Xk9mQ2vR8pL5nW3zB7"`})
	}
	got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}}))
	if len(got) != 1 {
		t.Fatalf("same secret value x3: want 1 finding, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0].Title, "3 occurrences") {
		t.Fatalf("deduped finding should report occurrence count: %q", got[0].Title)
	}
	if got[0].Line != 3 {
		t.Fatalf("deduped finding should anchor at first line 3, got %d", got[0].Line)
	}
}

func TestSecretDistinctValuesNotMerged(t *testing.T) {
	fd := FileDiff{Path: "config.go", AddedLines: []AddedLine{
		{Line: 3, Text: `api_key = "Xk9mQ2vR8pL5nW3zB7"`},
		{Line: 5, Text: `api_key = "Zp4tR7wQ9mK2vX8nB5"`},
	}}
	got := secretFindings(RunRules(ChangeSet{Files: []FileDiff{fd}}))
	if len(got) != 2 {
		t.Fatalf("distinct secret values: want 2 findings, got %d: %v", len(got), got)
	}
}

// --- Defect 3: security-removal head verification --------------------

func removalFD(path, content string, removed ...RemovedLine) FileDiff {
	return FileDiff{Path: path, Content: content, RemovedLines: removed, Removed: len(removed)}
}

func TestRemovalTestCleanupSuppressed(t *testing.T) {
	// gofr#1617/#1395 shapes: defer ctrl.Finish() (gomock no-op)
	// and defer server.Close() removed from test files when the
	// test moved to a helper. Test cleanup is not a security
	// regression.
	fd := removalFD("client_test.go",
		"package x\n\nfunc TestA(t *testing.T) {\n\tctrl := gomock.NewController(t)\n\t_ = ctrl\n}\n",
		RemovedLine{Line: 5, Text: "\tdefer ctrl.Finish()", NewLineHint: 5})
	if got := removalFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 0 {
		t.Fatalf("test cleanup removal fired: %v", got)
	}
	fd = removalFD("context_test.go",
		"package x\n\nfunc TestB(t *testing.T) {\n\tconfigs := testutil.NewServerConfigs(t)\n\t_ = configs\n}\n",
		RemovedLine{Line: 4, Text: "\tdefer server.Close()", NewLineHint: 4})
	if got := removalFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 0 {
		t.Fatalf("test server.Close removal fired: %v", got)
	}
}

func TestRemovalHeadStillContainsSuppressed(t *testing.T) {
	// gofr#1617 shape: the removed err-check and Close() lines
	// still exist at HEAD near the removal point (reformat/move
	// within the function), so nothing was actually removed.
	content := "package nats\n\nfunc (cm *CM) Connect() error {\n\tconnInterface, err := cm.connect()\n\tif err != nil {\n\t\treturn err\n\t}\n\tjs, err := cm.newJS(connInterface)\n\tif err != nil {\n\t\tconnInterface.Close()\n\t\treturn err\n\t}\n\t_ = js\n\treturn nil\n}\n"
	fd := removalFD("connection_manager.go", content,
		RemovedLine{Line: 87, Text: "\tif err != nil {", NewLineHint: 5},
		RemovedLine{Line: 93, Text: "\t\tconnInterface.Close()", NewLineHint: 10})
	if got := removalFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 0 {
		t.Fatalf("head-verified removal fired: %v", got)
	}
}

func TestRemovalTrueRemovalStillFires(t *testing.T) {
	// s16 shape: defer f.Close() deleted from production code,
	// no Close survives at HEAD — must still fire.
	content := "package x\n\nfunc ReadAll(path string) ([]byte, error) {\n\tf, err := os.Open(path)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn io.ReadAll(f)\n}\n"
	fd := removalFD("read.go", content,
		RemovedLine{Line: 9, Text: "\tdefer f.Close()", NewLineHint: 8})
	got := removalFindings(RunRules(ChangeSet{Files: []FileDiff{fd}}))
	if len(got) != 1 {
		t.Fatalf("true Close removal: want 1 finding, got %v", got)
	}
}

func TestRemovalMovedAcrossFilesSuppressed(t *testing.T) {
	a := removalFD("a.go",
		"package x\n\nfunc H() {\n\tserve()\n}\n",
		RemovedLine{Line: 4, Text: "\tif err := authenticate(r); err != nil {", NewLineHint: 4})
	b := FileDiff{Path: "b.go", Content: "package x\n\nfunc guard(r *Req) error {\n\tif err := authenticate(r); err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n",
		AddedLines: []AddedLine{{Line: 4, Text: "\tif err := authenticate(r); err != nil {"}}}
	if got := removalFindings(RunRules(ChangeSet{Files: []FileDiff{a, b}})); len(got) != 0 {
		t.Fatalf("cross-file moved guard fired: %v", got)
	}
}

func TestRemovalPartialRemovalStillFires(t *testing.T) {
	// Two identical defers existed; one was removed and the
	// survivor sits far from the removal point. Head presence
	// far away must not suppress a genuine partial removal.
	var sb strings.Builder
	sb.WriteString("package x\n\nfunc A() {\n\tf, _ := os.Open(\"a\")\n\t_ = f\n}\n")
	for i := 0; i < 40; i++ {
		sb.WriteString("\n")
	}
	sb.WriteString("func B() {\n\tg, _ := os.Open(\"b\")\n\tdefer g.Close()\n\t_ = g\n}\n")
	fd := removalFD("x.go", sb.String(),
		RemovedLine{Line: 5, Text: "\tdefer f.Close()", NewLineHint: 5})
	if got := removalFindings(RunRules(ChangeSet{Files: []FileDiff{fd}})); len(got) != 1 {
		t.Fatalf("partial removal: want 1 finding, got %v", got)
	}
}

// --- Defect 3b: ignored-error on void Close --------------------------

func TestIgnoredErrorVoidCloseSuppressed(t *testing.T) {
	// gofr#1617 shape: natsConnWrapper.Close() returns no error,
	// so a bare connInterface.Close() ignores nothing.
	content := "package nats\n\ntype natsConnWrapper struct{}\n\nfunc (w *natsConnWrapper) Close() {}\n\nfunc F(connInterface *natsConnWrapper) {\n\tconnInterface.Close()\n}\n"
	fd := FileDiff{Path: "connection_manager.go", Content: content,
		AddedLines: []AddedLine{{Line: 8, Text: "\tconnInterface.Close()"}}}
	if got := catsOf(RunRules(ChangeSet{Files: []FileDiff{fd}}))["ignored-error"]; len(got) != 0 {
		t.Fatalf("void Close flagged as ignored-error: %v", got)
	}
}

func TestIgnoredErrorRealCloseStillFires(t *testing.T) {
	content := "package x\n\nimport \"os\"\n\nfunc F(f *os.File) {\n\tf.Close()\n}\n"
	fd := FileDiff{Path: "x.go", Content: content,
		AddedLines: []AddedLine{{Line: 6, Text: "\tf.Close()"}}}
	if got := catsOf(RunRules(ChangeSet{Files: []FileDiff{fd}}))["ignored-error"]; len(got) != 1 {
		t.Fatalf("os.File Close: want 1 ignored-error, got %v", got)
	}
}

// --- Defect 4: untracked files in working-tree review ----------------

func TestUntrackedFilesIncludedInWorkingTreeReview(t *testing.T) {
	dir := t.TempDir()
	gitRunTest(t, dir, "init", "-q")
	gitRunTest(t, dir, "config", "user.email", "t@example.com")
	gitRunTest(t, dir, "config", "user.name", "t")
	if err := os.WriteFile(filepath.Join(dir, "base.go"), []byte("package x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("ignored.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRunTest(t, dir, "add", "-A")
	gitRunTest(t, dir, "commit", "-qm", "base")

	// Untracked new file carrying a secret; an ignored file; an
	// untracked binary.
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte("package x\n\nconst apiKey = \"Xk9mQ2vR8pL5nW3zB7\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.log"), []byte("api_key = \"Xk9mQ2vR8pL5nW3zB7\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blob.bin"), []byte{'P', 'K', 0, 1, 2}, 0o644); err != nil {
		t.Fatal(err)
	}

	diff, err := GitDiff(DiffOptions{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cs := BuildChangeSet(dir, diff, DefaultConfig())
	found := false
	for _, fd := range cs.Files {
		if fd.Path == "new.go" {
			found = true
		}
		if fd.Path == "ignored.log" {
			t.Fatalf("gitignored file entered the changeset")
		}
	}
	if !found {
		t.Fatalf("untracked new.go missing from changeset (files=%v skipped=%v)", cs.Files, cs.Skipped)
	}
	untracked := false
	for _, p := range cs.UntrackedFiles {
		if p == "new.go" {
			untracked = true
		}
	}
	if !untracked {
		t.Fatalf("cs.UntrackedFiles should list new.go: %v", cs.UntrackedFiles)
	}
	binFound := false
	for _, p := range cs.BinaryFiles {
		if p == "blob.bin" {
			binFound = true
		}
	}
	if !binFound {
		t.Fatalf("untracked binary should surface in BinaryFiles: %v", cs.BinaryFiles)
	}
	if got := secretFindings(RunRules(cs)); len(got) != 1 || got[0].File != "new.go" {
		t.Fatalf("secret in untracked file not reviewed: %v", got)
	}

	// Staged mode must NOT pull in untracked files.
	sdiff, err := GitDiff(DiffOptions{Dir: dir, Staged: true})
	if err != nil {
		t.Fatal(err)
	}
	scs := BuildChangeSet(dir, sdiff, DefaultConfig())
	for _, fd := range scs.Files {
		if fd.Path == "new.go" {
			t.Fatalf("staged review included untracked file")
		}
	}
	if len(scs.UntrackedFiles) != 0 {
		t.Fatalf("staged review reported untracked files: %v", scs.UntrackedFiles)
	}
}
