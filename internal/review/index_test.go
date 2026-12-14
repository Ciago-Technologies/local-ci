package review

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractGoSymbolsRefs(t *testing.T) {
	content := `package store

import "fmt"

type Store struct{ dir string }

func New(dir string) *Store { return &Store{dir: dir} }

func (s *Store) Save(id string, data []byte) error {
	fmt.Println(id)
	return s.flush()
}

func (s *Store) flush() error { return nil }

const MaxSize = 1024

var DefaultName = "x"
`
	syms, refs, imports, pkg := extractGo("store.go", content)
	if pkg != "store" {
		t.Fatalf("package: %q", pkg)
	}
	if len(imports) != 1 || imports[0] != "fmt" {
		t.Fatalf("imports: %v", imports)
	}
	byKey := map[string]Symbol{}
	for _, s := range syms {
		byKey[s.Key()] = s
	}
	save, ok := byKey["Store.Save"]
	if !ok || save.Kind != SymMethod || !save.Exported {
		t.Fatalf("Save symbol wrong: %+v", byKey)
	}
	if save.Signature != "(string, []byte) error" {
		t.Fatalf("Save signature: %q", save.Signature)
	}
	if byKey["New"].Signature != "(string) *Store" {
		t.Fatalf("New signature: %q", byKey["New"].Signature)
	}
	if byKey["Store"].Kind != SymType || byKey["MaxSize"].Kind != SymVar {
		t.Fatalf("type/var symbols: %+v", byKey)
	}
	if byKey["Store.flush"].Exported {
		t.Fatal("flush must be unexported")
	}
	foundPrintln, foundFlush := false, false
	for _, r := range refs {
		if r.Name == "Println" && r.Qualifier == "fmt" {
			foundPrintln = true
		}
		if r.Name == "flush" && r.Qualifier == "s" {
			foundFlush = true
		}
	}
	if !foundPrintln || !foundFlush {
		t.Fatalf("refs missing: %+v", refs)
	}
}

func TestExtractJSSymbolsRefs(t *testing.T) {
	content := `import { helper } from './util';

export function loadUser(id) {
  return helper(id);
}

export class Repo {
  find(id) { return loadUser(id); }
}

const formatName = (u) => u.name;

function internal() { return 1; }

export { formatName };
`
	syms, refs, imports := extractJS("app.js", content)
	byName := map[string]Symbol{}
	for _, s := range syms {
		byName[s.Name] = s
	}
	if !byName["loadUser"].Exported || byName["loadUser"].Kind != SymFunc {
		t.Fatalf("loadUser: %+v", byName)
	}
	if byName["Repo"].Kind != SymClass || !byName["Repo"].Exported {
		t.Fatalf("Repo: %+v", byName["Repo"])
	}
	if !byName["formatName"].Exported {
		t.Fatal("formatName should be exported via export list")
	}
	if byName["internal"].Exported {
		t.Fatal("internal must not be exported")
	}
	if len(imports) != 1 || imports[0] != "./util" {
		t.Fatalf("imports: %v", imports)
	}
	found := false
	for _, r := range refs {
		if r.Name == "loadUser" && r.Line == 8 {
			found = true
		}
	}
	if !found {
		t.Fatalf("call ref to loadUser missing: %+v", refs)
	}
}

func TestExtractPythonSymbolsRefs(t *testing.T) {
	content := `import os
from db import connect

MAX_RETRIES = 3

class Repo:
    def find(self, uid):
        return load_user(uid)

def load_user(uid):
    return connect(uid)

def _private():
    pass
`
	syms, refs, imports := extractPython("app.py", content)
	byName := map[string]Symbol{}
	for _, s := range syms {
		byName[s.Name] = s
	}
	if byName["Repo"].Kind != SymClass || !byName["Repo"].Exported {
		t.Fatalf("Repo: %+v", byName)
	}
	if byName["find"].Kind != SymMethod {
		t.Fatalf("find should be a method: %+v", byName["find"])
	}
	if byName["load_user"].Kind != SymFunc || !byName["load_user"].Exported {
		t.Fatalf("load_user: %+v", byName["load_user"])
	}
	if byName["_private"].Exported {
		t.Fatal("_private must not be exported")
	}
	if byName["MAX_RETRIES"].Kind != SymVar {
		t.Fatalf("MAX_RETRIES: %+v", byName["MAX_RETRIES"])
	}
	if len(imports) != 2 {
		t.Fatalf("imports: %v", imports)
	}
	found := false
	for _, r := range refs {
		if r.Name == "load_user" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ref to load_user missing: %+v", refs)
	}
}

func TestIndexBuildRefreshIncremental(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.go", "package a\n\nfunc A() int { return 1 }\n")
	write("b.go", "package a\n\nfunc B() int { return A() }\n")
	write(".gitignore", "ignored.go\n")
	write("ignored.go", "package a\n\nfunc Ignored() {}\n")

	cfg := DefaultConfig()
	ix, stats, err := BuildOrRefreshIndex(context.Background(), dir, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Files != 2 || stats.Reindexed != 2 {
		t.Fatalf("first build: %+v", stats)
	}
	if _, ok := ix.Files["ignored.go"]; ok {
		t.Fatal("gitignored file was indexed")
	}
	if len(ix.Definitions("A")) != 1 || len(ix.References("A")) == 0 {
		t.Fatalf("graph wrong: defs=%v refs=%v", ix.Definitions("A"), ix.References("A"))
	}

	// Persistence round-trip.
	ix2, err := LoadIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ix2.Definitions("B")) != 1 {
		t.Fatal("loaded index lost symbols")
	}

	// Modify one file: only it is re-indexed.
	write("a.go", "package a\n\nfunc A() int { return 2 }\n\nfunc C() int { return 3 }\n")
	_, stats, err = BuildOrRefreshIndex(context.Background(), dir, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Reindexed != 1 || stats.Reused != 1 {
		t.Fatalf("incremental refresh: %+v", stats)
	}

	// Staleness: modify without refreshing.
	write("b.go", "package a\n\nfunc B() int { return A() + C() }\n")
	st, exists, err := IndexStatus(dir, cfg)
	if err != nil || !exists {
		t.Fatalf("status: exists=%v err=%v", exists, err)
	}
	if st.Stale < 1 {
		t.Fatalf("expected stale files, got %+v", st)
	}

	// Delete a file: dropped on refresh.
	if err := os.Remove(filepath.Join(dir, "b.go")); err != nil {
		t.Fatal(err)
	}
	ix3, stats, err := BuildOrRefreshIndex(context.Background(), dir, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Removed != 1 || stats.Files != 1 {
		t.Fatalf("after delete: %+v", stats)
	}
	if _, ok := ix3.Files["b.go"]; ok {
		t.Fatal("deleted file still indexed")
	}
}

func TestTestFileAssociation(t *testing.T) {
	ix := BuildIndexFromContents(map[string]string{
		"store.go":      "package s\n\nfunc Save() {}\n",
		"store_test.go": "package s\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {}\n",
		"app.py":        "def run():\n    pass\n",
		"test_app.py":   "def test_run():\n    pass\n",
		"ui.ts":         "export function render() {}\n",
		"ui.test.ts":    "import { render } from './ui';\n",
	}, DefaultConfig())
	if got := ix.TestFileFor("store.go"); got != "store_test.go" {
		t.Fatalf("go test assoc: %q", got)
	}
	if got := ix.TestFileFor("app.py"); got != "test_app.py" {
		t.Fatalf("py test assoc: %q", got)
	}
	if got := ix.TestFileFor("ui.ts"); got != "ui.test.ts" {
		t.Fatalf("ts test assoc: %q", got)
	}
	if !ix.Files["store_test.go"].IsTest {
		t.Fatal("store_test.go should be marked as test")
	}
}

func TestContextConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Context.Enabled || cfg.Context.MaxSnippets != 5 || cfg.Context.TokenBudget != 2000 {
		t.Fatalf("context defaults: %+v", cfg.Context)
	}
	// Default model is qwen2.5-coder (small tier), so the
	// default budget is the halved small-model budget.
	if cfg.Tier != ModelTierSmall || cfg.ContextBudget() != 1000 {
		t.Fatalf("default small budget: tier=%s budget=%d", cfg.Tier, cfg.ContextBudget())
	}
	cfg.Tier = ModelTierMid
	if cfg.ContextBudget() != 2000 {
		t.Fatalf("mid budget: %d", cfg.ContextBudget())
	}
	cfg.Tier = ModelTierSmall
	if cfg.ContextBudget() != 1000 {
		t.Fatalf("small budget should halve: %d", cfg.ContextBudget())
	}
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, ".localci", "review.yaml"), []byte(`
context:
  enabled: false
  max_snippets: 3
provider:
  embeddings_model: nomic-embed-text
`), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALCI_REVIEW_EMBEDDINGS_MODEL", "env-embed")
	cfg, err = LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Context.Enabled || cfg.Context.MaxSnippets != 3 {
		t.Fatalf("context yaml: %+v", cfg.Context)
	}
	if cfg.Provider.EmbeddingsModel != "env-embed" {
		t.Fatalf("embeddings env override: %q", cfg.Provider.EmbeddingsModel)
	}
	if !strings.Contains(FormatIndexStats(IndexStats{Files: 3, Symbols: 9}), "3 file(s)") {
		t.Fatal("FormatIndexStats broken")
	}
}
