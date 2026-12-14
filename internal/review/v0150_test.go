package review

import (
	"strings"
	"testing"
)

// --- v0.15.0: missing-test-update signature-delta gate ---------------

func TestMissingTestUpdateBodyOnlyChange(t *testing.T) {
	base := "package store\n\nfunc Save(id string) error { return nil }\n"
	newC := "package store\n\nfunc Save(id string) error {\n\tif id == \"\" {\n\t\treturn errEmpty\n\t}\n\treturn nil\n}\n"
	files := map[string]string{
		"store.go":      newC,
		"store_test.go": "package store\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {}\n",
	}
	fd := FileDiff{Path: "store.go", Content: newC, AddedLines: addedAll(newC)}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"store.go": base}) {
		if f.Source == "rule:cross-file/missing-test-update" {
			t.Fatalf("body-only change must not demand a test update: %+v", f)
		}
	}
}

func TestMissingTestUpdateSignatureDelta(t *testing.T) {
	files := map[string]string{
		"store.go":      cfStoreNew,
		"store_test.go": "package store\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {}\n",
	}
	fd := FileDiff{Path: "store.go", Content: cfStoreNew, AddedLines: addedAll(cfStoreNew)}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	found := false
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"store.go": cfStoreBase}) {
		if f.Source == "rule:cross-file/missing-test-update" {
			found = true
		}
	}
	if !found {
		t.Fatal("signature change without test update must flag")
	}
}

func TestMissingTestUpdatePureRename(t *testing.T) {
	base := "package store\n\nfunc Save(id string) error { return nil }\n"
	newC := "package store\n\nfunc Persist(id string) error { return nil }\n"
	files := map[string]string{
		"store.go":      newC,
		"store_test.go": "package store\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {}\n",
	}
	fd := FileDiff{Path: "store.go", Content: newC, AddedLines: addedAll(newC)}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"store.go": base}) {
		if f.Source == "rule:cross-file/missing-test-update" {
			t.Fatalf("pure rename (identical signature) must not demand a test update: %+v", f)
		}
	}
}

func TestMissingTestUpdateNewExportedSymbol(t *testing.T) {
	base := "package store\n\nfunc Save(id string) error { return nil }\n"
	newC := "package store\n\nfunc Save(id string) error { return nil }\n\nfunc Load(id string) error { return nil }\n"
	files := map[string]string{
		"store.go":      newC,
		"store_test.go": "package store\n\nimport \"testing\"\n\nfunc TestSave(t *testing.T) {}\n",
	}
	fd := FileDiff{Path: "store.go", Content: newC, AddedLines: addedAll(newC)}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	found := false
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"store.go": base}) {
		if f.Source == "rule:cross-file/missing-test-update" {
			found = true
			if !strings.Contains(f.Title, "Load") {
				t.Fatalf("title should name the new symbol: %q", f.Title)
			}
		}
	}
	if !found {
		t.Fatal("new exported symbol without test update must flag")
	}
}

// --- v0.15.0: multi-line evidence -------------------------------------

const mlContent = "package a\n\nfunc f() {\n\tq := \"SELECT * FROM t WHERE id = \" + id\n\trows, err := db.Query(q)\n\t_ = rows\n\t_ = err\n}\n"

func mlFD() FileDiff {
	fd := FileDiff{Path: "a.go", Content: mlContent}
	for i, l := range strings.Split(strings.TrimSuffix(mlContent, "\n"), "\n") {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: i + 1, Text: l})
	}
	return fd
}

func TestMultiLineEvidenceForward(t *testing.T) {
	fd := mlFD()
	f := Finding{File: "a.go", Line: 4, Evidence: "q := \"SELECT * FROM t WHERE id = \" + id\nrows, err := db.Query(q)"}
	if !ValidateEvidence(f, &fd) {
		t.Fatal("verbatim two-line evidence rejected")
	}
	v, start, end := validateFindingDetailed(f, map[string]*FileDiff{"a.go": &fd}, nil, nil)
	if v != evidenceOK || start != 4 || end != 5 {
		t.Fatalf("want ok range 4-5, got v=%v %d-%d", v, start, end)
	}
}

func TestMultiLineEvidenceBackwardAnchor(t *testing.T) {
	fd := mlFD()
	// Model cites the sink line (5); evidence spans 4-5.
	f := Finding{File: "a.go", Line: 5, Evidence: "q := \"SELECT * FROM t WHERE id = \" + id\nrows, err := db.Query(q)"}
	v, start, end := validateFindingDetailed(f, map[string]*FileDiff{"a.go": &fd}, nil, nil)
	if v != evidenceOK || start != 4 || end != 5 {
		t.Fatalf("want ok re-anchored 4-5, got v=%v %d-%d", v, start, end)
	}
}

func TestMultiLineEvidenceMiddleAnchor(t *testing.T) {
	content := "package page\n\nfunc Page(items []string, page, size int) []string {\n\tstart := page * size\n\tend := start + size\n\tif end > len(items) {\n\t\tend = len(items) - 1\n\t}\n\treturn items[start:end]\n}\n"
	fd := FileDiff{Path: "page.go", Content: content}
	for i, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: i + 1, Text: l})
	}
	// Cited line 8 (the closing brace) sits in the middle of
	// the quoted span 6-9.
	f := Finding{File: "page.go", Line: 8, Evidence: "if end > len(items) {\n\t\tend = len(items) - 1\n\t}\n\treturn items[start:end]"}
	v, start, end := validateFindingDetailed(f, map[string]*FileDiff{"page.go": &fd}, nil, nil)
	if v != evidenceOK || start != 6 || end != 9 {
		t.Fatalf("want ok range 6-9, got v=%v %d-%d", v, start, end)
	}
}

func TestMultiLineEvidenceFabricatedOperator(t *testing.T) {
	// The "-" exists three lines below; a token-bag range match
	// would borrow it. Verbatim matching must reject.
	content := "package page\n\nfunc Page(page, size int) {\n\tstart := page * size\n\tend := start + size\n\t_ = end\n\t_ = len(items) - 1\n}\n"
	fd := FileDiff{Path: "page.go", Content: content}
	for i, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: i + 1, Text: l})
	}
	f := Finding{File: "page.go", Line: 4, Evidence: "start := page - size"}
	if ValidateEvidence(f, &fd) {
		t.Fatal("fabricated operator accepted via range token borrowing")
	}
}

func TestMultiLineEvidenceFabricatedLine(t *testing.T) {
	fd := mlFD()
	f := Finding{File: "a.go", Line: 4, Evidence: "q := \"SELECT * FROM t WHERE id = \" + id\nrows, err := db.Exec(q)"}
	if ValidateEvidence(f, &fd) {
		t.Fatal("multi-line evidence with fabricated second line accepted")
	}
}

// --- v0.15.0: cross-line model/rule dedupe ------------------------------

func TestCrossLineDedupeCarriesModelFix(t *testing.T) {
	det := Finding{File: "a.go", Line: 5, Category: "sql-injection", Severity: SeverityCritical,
		Confidence: 0.9, Source: "rule:sql-injection/string-built-query", State: StateConfirmed,
		Title: "rule title", Evidence: "rows, err := db.Query(q)"}
	mod := Finding{File: "a.go", Line: 4, EndLine: 5, Category: "sql-injection", Severity: SeverityWarning,
		Confidence: 0.9, Source: "model", State: StateConfirmed, Title: "model title",
		Evidence:   "q := \"SELECT * FROM t WHERE id = \" + id\nrows, err := db.Query(q)",
		Suggestion: "\trows, err := db.Query(\"SELECT * FROM t WHERE id = ?\", id)"}
	kept, _ := Judge([]Finding{det, mod}, Config{MinConfidence: 0.5, Tier: ModelTierMid}, nil, nil)
	if len(kept) != 1 {
		t.Fatalf("want 1 merged finding, got %+v", kept)
	}
	k := kept[0]
	if k.Title != "rule title" || k.Severity != SeverityCritical {
		t.Fatalf("rule wording/severity must win: %+v", k)
	}
	if k.Suggestion != mod.Suggestion {
		t.Fatalf("model fix must be carried: %+v", k)
	}
	if k.Line != 4 || k.EndLine != 5 {
		t.Fatalf("merged span must be the model's validated range 4-5: %+v", k)
	}
}

func TestCrossLineDedupeDropsUnanchoredFix(t *testing.T) {
	det := Finding{File: "a.go", Line: 7, Category: "sql-injection", Severity: SeverityCritical,
		Confidence: 0.9, Source: "rule:sql-injection/string-built-query", State: StateConfirmed,
		Title: "rule title", Evidence: "rows, err := db.Query(q)"}
	mod := Finding{File: "a.go", Line: 5, Category: "sql-injection", Severity: SeverityWarning,
		Confidence: 0.9, Source: "model", State: StateConfirmed, Title: "model title",
		Evidence: "q := \"SELECT\" + id", Suggestion: "\tq := \"SELECT ?\""}
	kept, _ := Judge([]Finding{det, mod}, Config{MinConfidence: 0.5, Tier: ModelTierMid}, nil, nil)
	if len(kept) != 1 {
		t.Fatalf("want 1 merged finding, got %+v", kept)
	}
	if kept[0].Suggestion != "" {
		t.Fatalf("fix anchored outside the rule span must be dropped: %+v", kept[0])
	}
	if kept[0].Line != 7 {
		t.Fatalf("merged finding must keep the rule anchor: %+v", kept[0])
	}
}

func TestCrossLineDedupeWindowBoundary(t *testing.T) {
	det := Finding{File: "a.go", Line: 9, Category: "sql-injection", Severity: SeverityCritical,
		Confidence: 0.9, Source: "rule:sql-injection/string-built-query", State: StateConfirmed, Title: "rule"}
	mod := Finding{File: "a.go", Line: 5, Category: "sql-injection", Severity: SeverityWarning,
		Confidence: 0.9, Source: "model", State: StateConfirmed, Title: "model"}
	kept, _ := Judge([]Finding{det, mod}, Config{MinConfidence: 0.5, Tier: ModelTierMid}, nil, nil)
	if len(kept) != 2 {
		t.Fatalf("findings 4 lines apart must not merge: %+v", kept)
	}
}

// --- v0.15.0: Rust adversarial fixtures --------------------------------

func TestRustAmbiguousMethodGuard(t *testing.T) {
	base := "pub struct Store;\n\nimpl Store {\n    pub fn put(&self, id: &str) {}\n}\n\npub struct Cache;\n\nimpl Cache {\n    pub fn put(&self, id: &str) {}\n}\n"
	newC := "pub struct Store;\n\nimpl Store {\n    pub fn put(&self, id: &str, value: String) {}\n}\n\npub struct Cache;\n\nimpl Cache {\n    pub fn put(&self, id: &str) {}\n}\n"
	caller := "use demo::store::Store;\n\npub fn run(s: &Store) {\n    s.put(\"a\");\n}\n"
	files := map[string]string{
		"crates/demo/src/store.rs": newC,
		"crates/demo/src/run.rs":   caller,
	}
	fd := FileDiff{Path: "crates/demo/src/store.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 4, Text: "    pub fn put(&self, id: &str, value: String) {}"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/store.rs": base}) {
		if f.Source == "rule:cross-file/signature-change" {
			t.Fatalf("ambiguous same-name methods must be skipped: %+v", f)
		}
	}
	// Control: without Cache.put the same change must flag —
	// proves the guard, not a dead rule, suppressed it.
	base1 := "pub struct Store;\n\nimpl Store {\n    pub fn put(&self, id: &str) {}\n}\n"
	new1 := "pub struct Store;\n\nimpl Store {\n    pub fn put(&self, id: &str, value: String) {}\n}\n"
	files1 := map[string]string{
		"crates/demo/src/store.rs": new1,
		"crates/demo/src/run.rs":   caller,
	}
	fd1 := FileDiff{Path: "crates/demo/src/store.rs", Content: new1,
		AddedLines: []AddedLine{{Line: 4, Text: "    pub fn put(&self, id: &str, value: String) {}"}}}
	cs1, ix1 := crossFileFixture(files1, []FileDiff{fd1})
	found := false
	for _, f := range RunCrossFileRules(cs1, ix1, map[string]string{"crates/demo/src/store.rs": base1}) {
		if f.Source == "rule:cross-file/signature-change" {
			found = true
		}
	}
	if !found {
		t.Fatal("control: unambiguous method signature change must flag")
	}
}

func TestRustTraitInScopeSignatureChange(t *testing.T) {
	base := "pub trait Store {\n    fn put(&self, id: &str);\n}\n\npub struct Db;\n\nimpl Store for Db {\n    fn put(&self, id: &str) {}\n}\n"
	newC := "pub trait Store {\n    fn put(&self, id: &str, value: String);\n}\n\npub struct Db;\n\nimpl Store for Db {\n    fn put(&self, id: &str, value: String) {}\n}\n"
	caller := "use demo::store::{Db, Store};\n\npub fn run(db: &Db) {\n    db.put(\"a\");\n}\n"
	files := map[string]string{
		"crates/demo/src/store.rs": newC,
		"crates/demo/src/run.rs":   caller,
	}
	fd := FileDiff{Path: "crates/demo/src/store.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 2, Text: "    fn put(&self, id: &str, value: String);"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	found := false
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/store.rs": base}) {
		if f.Source == "rule:cross-file/signature-change" && strings.Contains(f.Title, "run.rs:4") {
			found = true
		}
	}
	if !found {
		t.Fatalf("trait method signature change must flag trait-in-scope caller, got %+v",
			RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/store.rs": base}))
	}
}

func TestRustCfgVariantDuplicateSkipped(t *testing.T) {
	base := "#[cfg(unix)]\npub fn sep() -> u8 { b'/' }\n\n#[cfg(windows)]\npub fn sep() -> u8 { b'\\\\' }\n"
	newC := "#[cfg(unix)]\npub fn sep() -> u8 { b'/' }\n\n#[cfg(windows)]\npub fn sep(mode: u8) -> u8 { mode }\n"
	caller := "use demo::path::sep;\n\npub fn run() -> u8 {\n    sep()\n}\n"
	files := map[string]string{
		"crates/demo/src/path.rs": newC,
		"crates/demo/src/run.rs":  caller,
	}
	fd := FileDiff{Path: "crates/demo/src/path.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 5, Text: "pub fn sep(mode: u8) -> u8 { mode }"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/path.rs": base}) {
		if f.Source == "rule:cross-file/signature-change" {
			t.Fatalf("cfg-variant duplicate definitions must be skipped, not guessed: %+v", f)
		}
	}
}

func TestRustWhereClauseBoundOnlyChange(t *testing.T) {
	base := "pub fn render<T>(value: T) -> String\nwhere\n    T: Clone,\n{\n    String::new()\n}\n"
	newC := "pub fn render<T>(value: T) -> String\nwhere\n    T: Clone + Send,\n{\n    String::new()\n}\n"
	caller := "use demo::render::render;\n\npub fn run() -> String {\n    render(1)\n}\n"
	files := map[string]string{
		"crates/demo/src/render.rs": newC,
		"crates/demo/src/run.rs":    caller,
	}
	fd := FileDiff{Path: "crates/demo/src/render.rs", Content: newC,
		AddedLines: []AddedLine{{Line: 3, Text: "    T: Clone + Send,"}}}
	cs, ix := crossFileFixture(files, []FileDiff{fd})
	for _, f := range RunCrossFileRules(cs, ix, map[string]string{"crates/demo/src/render.rs": base}) {
		if f.Source == "rule:cross-file/signature-change" {
			t.Fatalf("bound-only change is not a signature delta: %+v", f)
		}
	}
	// The extractor must still find the fn with its return type.
	syms, _, _, _, _ := extractRust("crates/demo/src/render.rs", newC)
	found := false
	for _, s := range syms {
		if s.Name == "render" {
			found = true
			if s.Signature != "(T) -> String" {
				t.Fatalf("where-clause fn signature = %q, want (T) -> String", s.Signature)
			}
		}
	}
	if !found {
		t.Fatal("where-clause fn not extracted")
	}
}

func TestRustMultiLineRawStringBraceSafety(t *testing.T) {
	content := "pub struct Store;\n\nimpl Store {\n    pub fn template(&self) -> &'static str {\n        r#\"\n            \" } }\n            {\n        \"#\n    }\n\n    pub fn put(&self, id: &str) {}\n}\n\npub fn after() {}\n"
	syms, _, _, _, _ := extractRust("crates/demo/src/store.rs", content)
	byName := map[string]Symbol{}
	for _, s := range syms {
		byName[s.Key()] = s
	}
	put, ok := byName["Store.put"]
	if !ok {
		t.Fatalf("method after multi-line raw string lost (brace counting): %+v", syms)
	}
	if put.Receiver != "Store" {
		t.Fatalf("put receiver = %q, want Store", put.Receiver)
	}
	if _, ok := byName["after"]; !ok {
		t.Fatalf("free fn after impl lost: %+v", syms)
	}
	tmpl := byName["Store.template"]
	if tmpl.EndLine != 9 {
		t.Fatalf("template EndLine = %d, want 9 (raw-string braces must not close the body)", tmpl.EndLine)
	}
}

func TestRustBlockCommentAndCharBraceSafety(t *testing.T) {
	content := "pub fn f() -> char {\n    /* outer { /* nested } */ still comment } */\n    '{'\n}\n\npub fn g() {}\n"
	syms, _, _, _, _ := extractRust("crates/demo/src/a.rs", content)
	names := map[string]bool{}
	for _, s := range syms {
		names[s.Name] = true
	}
	if !names["f"] || !names["g"] {
		t.Fatalf("block comment / char brace broke extraction: %+v", syms)
	}
	for _, s := range syms {
		if s.Name == "f" && s.EndLine != 4 {
			t.Fatalf("f EndLine = %d, want 4", s.EndLine)
		}
	}
}

func TestRustDestructuringPatternBodyEnd(t *testing.T) {
	// Found by the rust-std fuzz: a destructuring pattern in the
	// parameter list opened/closed naive brace counting on the
	// fn line, truncating the body span.
	content := "pub fn parse_flag(Ident { name, span }: Ident) -> bool {\n    let _ = name;\n    true\n}\n\npub fn g() {}\n"
	syms, _, _, _, _ := extractRust("crates/demo/src/a.rs", content)
	byName := map[string]Symbol{}
	for _, s := range syms {
		byName[s.Name] = s
	}
	pf, ok := byName["parse_flag"]
	if !ok {
		t.Fatalf("parse_flag not extracted: %+v", syms)
	}
	if pf.EndLine != 4 {
		t.Fatalf("parse_flag EndLine = %d, want 4", pf.EndLine)
	}
	if pf.Signature != "(Ident) -> bool" {
		t.Fatalf("parse_flag signature = %q", pf.Signature)
	}
	if _, ok := byName["g"]; !ok {
		t.Fatalf("fn after destructuring fn lost: %+v", syms)
	}
}

func TestRustArrayReturnBodyEnd(t *testing.T) {
	// Also from the rust-std fuzz: ';' inside an array return
	// type ([T; 1]) is not a body-less declaration terminator.
	content := "pub fn items(&self) -> SmallVec<[Item; 1]> {\n    SmallVec::new()\n}\n"
	syms, _, _, _, _ := extractRust("crates/demo/src/a.rs", content)
	if len(syms) != 1 || syms[0].EndLine != 3 {
		t.Fatalf("array-return fn span wrong: %+v", syms)
	}
}

func TestRustLifetimeNotCharLiteral(t *testing.T) {
	content := "pub fn pick<'a>(a: &'a str, b: &'a str) -> &'a str {\n    a\n}\n\npub fn g() {}\n"
	syms, _, _, _, _ := extractRust("crates/demo/src/a.rs", content)
	byName := map[string]Symbol{}
	for _, s := range syms {
		byName[s.Name] = s
	}
	pick, ok := byName["pick"]
	if !ok {
		t.Fatalf("lifetime fn not extracted: %+v", syms)
	}
	if pick.Signature != "(&str, &str) -> &str" {
		t.Fatalf("pick signature = %q", pick.Signature)
	}
	if _, ok := byName["g"]; !ok {
		t.Fatalf("fn after lifetime fn lost: %+v", syms)
	}
}
