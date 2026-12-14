package review

import (
	"strings"
	"testing"
)

func rustSym(t *testing.T, syms []Symbol, name string) Symbol {
	t.Helper()
	for _, s := range syms {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("symbol %q not extracted from %+v", name, syms)
	return Symbol{}
}

func TestRustExtractFreeFn(t *testing.T) {
	src := "pub fn greet(name: &str, loud: bool) -> String {\n    name.to_string()\n}\n\nfn helper(x: i32) -> i32 { x + 1 }\n"
	syms, _, _, pkg, _ := extractRust("crates/demo/src/lib.rs", src)
	if pkg != "demo" {
		t.Fatalf("crate name: got %q", pkg)
	}
	g := rustSym(t, syms, "greet")
	if g.Kind != SymFunc || !g.Exported || g.Signature != "(&str, bool) -> String" {
		t.Fatalf("greet: %+v", g)
	}
	if g.Line != 1 || g.EndLine != 3 {
		t.Fatalf("greet span: %+v", g)
	}
	h := rustSym(t, syms, "helper")
	if h.Exported || h.Signature != "(i32) -> i32" {
		t.Fatalf("helper: %+v", h)
	}
}

func TestRustExtractImplMethod(t *testing.T) {
	src := `pub struct Store {
    path: String,
}

impl Store {
    pub fn new(path: String) -> Self {
        Self { path }
    }

    pub async fn save(&self, id: &str, data: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}

impl Clone for Store {
    fn clone(&self) -> Self {
        Self { path: self.path.clone() }
    }
}
`
	syms, _, _, _, _ := extractRust("crates/demo/src/store.rs", src)
	st := rustSym(t, syms, "Store")
	if st.Kind != SymType || !st.Exported || st.EndLine != 3 {
		t.Fatalf("Store: %+v", st)
	}
	nw := rustSym(t, syms, "new")
	if nw.Kind != SymMethod || nw.Receiver != "Store" || nw.Signature != "(String) -> Self" {
		t.Fatalf("new: %+v", nw)
	}
	sv := rustSym(t, syms, "save")
	if sv.Kind != SymMethod || sv.Receiver != "Store" || sv.Signature != "(&str, &[u8]) -> Result<(), Error>" {
		t.Fatalf("save: %+v", sv)
	}
	cl := rustSym(t, syms, "clone")
	if cl.Receiver != "Store" || cl.Exported {
		t.Fatalf("clone: %+v", cl)
	}
}

func TestRustExtractTraitAndGenerics(t *testing.T) {
	src := `pub trait Repo {
    fn get(&self, id: &str) -> Option<String>;
    fn put(&mut self, id: &str, value: String);
}

pub fn first<T: Clone>(items: &[T]) -> Option<T> {
    items.first().cloned()
}

pub(crate) fn internal(x: u64) -> u64 { x }
`
	syms, _, _, _, _ := extractRust("crates/demo/src/repo.rs", src)
	rp := rustSym(t, syms, "Repo")
	if rp.Kind != SymType || !rp.Exported {
		t.Fatalf("Repo: %+v", rp)
	}
	get := rustSym(t, syms, "get")
	if get.Kind != SymMethod || get.Receiver != "Repo" || get.Signature != "(&str) -> Option<String>" {
		t.Fatalf("get: %+v", get)
	}
	first := rustSym(t, syms, "first")
	if first.Signature != "(&[T]) -> Option<T>" {
		t.Fatalf("first: %+v", first)
	}
	internal := rustSym(t, syms, "internal")
	if !internal.Exported {
		t.Fatalf("pub(crate) must count as exported: %+v", internal)
	}
}

func TestRustExtractTypesConstsImports(t *testing.T) {
	src := `use crate::store::{Store, Config as Cfg};
use std::collections::HashMap;

pub enum Status {
    Active,
    Done,
}

pub type IdMap = HashMap<String, u64>;

pub const MAX_RETRIES: u32 = 3;

static mut COUNTER: u64 = 0;

#[cfg(test)]
mod tests {
    #[test]
    fn it_works() {}
}
`
	syms, _, imports, _, inline := extractRust("crates/demo/src/types.rs", src)
	if !inline {
		t.Fatal("inline tests not detected")
	}
	if s := rustSym(t, syms, "Status"); s.Kind != SymType || s.EndLine != 7 {
		t.Fatalf("Status: %+v", s)
	}
	if s := rustSym(t, syms, "IdMap"); s.Kind != SymType {
		t.Fatalf("IdMap: %+v", s)
	}
	if s := rustSym(t, syms, "MAX_RETRIES"); s.Kind != SymVar || !s.Exported {
		t.Fatalf("MAX_RETRIES: %+v", s)
	}
	want := map[string]bool{"crate::store::Store": true, "crate::store::Config": true, "std::collections::HashMap": true}
	for _, imp := range imports {
		delete(want, imp)
	}
	if len(want) != 0 {
		t.Fatalf("imports missing %v (got %v)", want, imports)
	}
}

func TestRustSignatureNormalisation(t *testing.T) {
	// Parameter renames and lifetime-only changes must not
	// change the canonical signature.
	a := rustSignature("fn f<'a>(name: &'a str, mut count: i32) -> &'a str {")
	b := rustSignature("fn f<'b>(label: &'b str, total: i32) -> &'b str {")
	if a != b {
		t.Fatalf("rename/lifetime change altered signature: %q vs %q", a, b)
	}
	c := rustSignature("fn f(name: &str, count: i64) -> &str {")
	if a == c {
		t.Fatalf("type change must alter signature: %q", a)
	}
}

const (
	rsStoreBase = "pub fn save(id: &str) -> Result<(), Error> {\n    Ok(())\n}\n"
	rsStoreNew  = "pub fn save(id: &str, data: &[u8]) -> Result<(), Error> {\n    Ok(())\n}\n"
	rsCaller    = "use demo::store::save;\n\npub fn run() {\n    let _ = save(\"a\");\n}\n"
)

func TestRustCrossFileSignatureChange(t *testing.T) {
	files := map[string]string{
		"crates/demo/src/store.rs": rsStoreNew,
		"crates/demo/src/main.rs":  rsCaller,
	}
	fd := FileDiff{Path: "crates/demo/src/store.rs", Content: rsStoreNew,
		AddedLines: []AddedLine{{Line: 1, Text: "pub fn save(id: &str, data: &[u8]) -> Result<(), Error> {"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/store.rs": rsStoreBase})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %+v", findings)
	}
	f := findings[0]
	if f.Source != "rule:cross-file/signature-change" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Title, "main.rs:4") {
		t.Fatalf("title should name stale caller: %q", f.Title)
	}
}

func TestRustCrossFileMethodSignatureChange(t *testing.T) {
	base := "pub struct Store;\n\nimpl Store {\n    pub fn put(&self, id: &str) {}\n}\n"
	newC := "pub struct Store;\n\nimpl Store {\n    pub fn put(&self, id: &str, value: String) {}\n}\n"
	caller := "use demo::store::Store;\n\npub fn run(s: &Store) {\n    s.put(\"a\");\n}\n"
	files := map[string]string{
		"crates/demo/src/store.rs": newC,
		"crates/demo/src/run.rs":   caller,
	}
	fd := FileDiff{Path: "crates/demo/src/store.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 4, Text: "    pub fn put(&self, id: &str, value: String) {}"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/store.rs": base})
	found := false
	for _, f := range findings {
		if f.Source == "rule:cross-file/signature-change" && strings.Contains(f.Title, "run.rs:4") {
			found = true
		}
	}
	if !found {
		t.Fatalf("method signature change should flag stale caller, got %+v", findings)
	}
}

func TestRustCrossFileRemovedSymbol(t *testing.T) {
	base := "pub fn old_api() {}\n\npub fn new_api() {}\n"
	newC := "pub fn new_api() {}\n"
	caller := "use demo::api::old_api;\n\npub fn run() {\n    old_api();\n}\n"
	files := map[string]string{
		"crates/demo/src/api.rs": newC,
		"crates/demo/src/run.rs": caller,
	}
	fd := FileDiff{Path: "crates/demo/src/api.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 1, Text: "pub fn new_api() {}"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/api.rs": base})
	found := false
	for _, f := range findings {
		if f.Source == "rule:cross-file/removed-symbol" && f.File == "crates/demo/src/run.rs" {
			found = true
		}
	}
	if !found {
		t.Fatalf("removed symbol should be flagged, got %+v", findings)
	}
}

func TestRustRemovedFreeFnIgnoresDotMethod(t *testing.T) {
	// A dot-method call sharing the removed free function's name
	// (pool()?.acquire()) must not count as a reference to it.
	base := "pub fn acquire() {}\n"
	newC := "pub fn begin() { pool.acquire(); }\n"
	caller := "use demo::api::acquire;\n\npub fn run() { acquire(); }\n"
	files := map[string]string{
		"crates/demo/src/api.rs": newC,
		"crates/demo/src/run.rs": caller,
	}
	fd := FileDiff{Path: "crates/demo/src/api.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 1, Text: "pub fn begin() { pool.acquire(); }"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	findings := RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/api.rs": base})
	for _, f := range findings {
		if f.Source == "rule:cross-file/removed-symbol" && f.File == "crates/demo/src/api.rs" {
			t.Fatalf("dot-method call must not match removed free fn: %+v", f)
		}
	}
	found := false
	for _, f := range findings {
		if f.Source == "rule:cross-file/removed-symbol" && f.File == "crates/demo/src/run.rs" {
			found = true
		}
	}
	if !found {
		t.Fatalf("genuine caller should still be flagged, got %+v", findings)
	}
}

func TestRustTestAssociation(t *testing.T) {
	files := map[string]string{
		"crates/demo/src/store.rs":   "pub fn save() {}\n",
		"crates/demo/tests/store.rs": "use demo::store::save;\n\n#[test]\nfn saves() { save(); }\n",
		"crates/demo/src/api.rs":     "pub fn go() {}\n\n#[cfg(test)]\nmod tests {}\n",
	}
	ix := BuildIndexFromContents(files, DefaultConfig())
	if got := ix.TestFileFor("crates/demo/src/store.rs"); got != "crates/demo/tests/store.rs" {
		t.Fatalf("tests/ association: got %q", got)
	}
	if got := ix.TestFileFor("crates/demo/src/api.rs"); got != "crates/demo/src/api.rs" {
		t.Fatalf("inline-test association: got %q", got)
	}
	if !isTestPath("crates/demo/tests/store.rs") {
		t.Fatal("tests/ path must be a test path")
	}
}

func TestRustReferenceTestAssociation(t *testing.T) {
	// Integration tests named by feature (not source stem) still
	// associate when they reference the file's symbols.
	files := map[string]string{
		"crates/demo/src/dag.rs":       "pub fn ancestors(id: u64) -> Vec<u64> { vec![] }\n",
		"crates/demo/tests/api.rs":     "use demo::dag::ancestors;\n\n#[test]\nfn walks() { ancestors(1); }\n",
		"crates/demo/src/unrelated.rs": "pub fn other() {}\n",
	}
	ix := BuildIndexFromContents(files, DefaultConfig())
	if got := ix.TestFileFor("crates/demo/src/dag.rs"); got != "crates/demo/tests/api.rs" {
		t.Fatalf("reference association: got %q", got)
	}
	if got := ix.TestFileFor("crates/demo/src/unrelated.rs"); got != "" {
		t.Fatalf("unrelated file must have no association, got %q", got)
	}
}
