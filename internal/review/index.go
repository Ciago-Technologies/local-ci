package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Repo index (Phase 2): a local, embedded index of the codebase —
// symbols, references, imports, test associations, and a lexical
// (BM25) document set — persisted under .localci/index/. It powers
// repo-wide review context and the cross-file deterministic rules.
//
// Name resolution is name-based (plus a package/import guard for
// Go), not full type checking: two same-named symbols in different
// packages can conflate. That limit is deliberate — the index is
// pure Go, CGO-free, and builds in milliseconds — and is stated in
// the docs.

const indexVersion = 4 // v4: Symbol.Trait records Rust trait-impl methods (v3: Ref.Method)

// Symbol kinds.
const (
	SymFunc   = "func"
	SymMethod = "method"
	SymType   = "type"
	SymClass  = "class"
	SymVar    = "var"
)

// Symbol is one definition extracted from a file.
type Symbol struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	EndLine   int    `json:"end_line"`
	Signature string `json:"signature,omitempty"` // canonical type signature (Go)
	Receiver  string `json:"receiver,omitempty"`  // Go method receiver base type
	Trait     string `json:"trait,omitempty"`     // Rust: trait this method belongs to (decl or impl)
	Exported  bool   `json:"exported"`
	Package   string `json:"package,omitempty"` // Go package name
}

// Key uniquely identifies a symbol within its file for signature
// comparison: Receiver.Name for methods, Name otherwise.
func (s Symbol) Key() string {
	if s.Receiver != "" {
		return s.Receiver + "." + s.Name
	}
	return s.Name
}

// logicalReceiver collapses a Rust trait declaration and its
// impls to one logical method owner (the trait), so the
// ambiguity guard does not treat Store.put (trait) and Db.put
// (impl Store for Db) as two unrelated receivers.
func logicalReceiver(s Symbol) string {
	if s.Trait != "" {
		return s.Trait
	}
	return s.Receiver
}

// Ref is one reference to a name (call site or selector use).
type Ref struct {
	Name      string `json:"name"`
	Qualifier string `json:"qualifier,omitempty"` // selector base identifier, e.g. "store" in store.Save
	File      string `json:"file"`
	Line      int    `json:"line"`
	// IsCall marks call sites (x.Save(), Save()). Non-call
	// selector references (field accesses, method values) are
	// excluded from CallersOf but still count as references for
	// removed-symbol checks.
	IsCall bool `json:"is_call,omitempty"`
	// Method marks dot-method calls (x.save(), pool()?.acquire())
	// as opposed to plain/path calls (save(), Store::save()).
	// Rust free functions must not match dot-method refs that
	// happen to share a name.
	Method bool `json:"method,omitempty"`
}

// FileIndex is the persisted per-file index record. Content itself
// is not stored; the hash guards freshness and content is read
// from disk (or the in-memory map in eval/tests).
type FileIndex struct {
	Path    string   `json:"path"`
	Hash    string   `json:"hash"`
	Lang    string   `json:"lang"`
	Package string   `json:"package,omitempty"`
	Symbols []Symbol `json:"symbols,omitempty"`
	Imports []string `json:"imports,omitempty"`
	Refs    []Ref    `json:"refs,omitempty"`
	IsTest  bool     `json:"is_test,omitempty"`
	// HasInlineTests marks Rust files carrying a #[cfg(test)]
	// module: the file is its own test association.
	HasInlineTests bool `json:"has_inline_tests,omitempty"`
}

// snippet is one BM25 document: a symbol body or a file window.
type snippet struct {
	ID        string
	File      string
	StartLine int
	EndLine   int
	Symbol    string
	Kind      string // "definition" | "file"
	Text      string
	Terms     map[string]int
	Len       int
	Hash      string
}

// Index is the in-memory repo index with derived lookup structures.
type Index struct {
	Version int                   `json:"version"`
	BuiltAt time.Time             `json:"built_at"`
	HeadSHA string                `json:"head_sha,omitempty"`
	Files   map[string]*FileIndex `json:"files"`

	dir        string
	inMemory   bool
	contents   map[string]string
	defs       map[string][]Symbol
	refsByName map[string][]Ref
	docs       []snippet
	docFreq    map[string]int
	avgDocLen  float64
	embeddings map[string][]float64
	embHashes  map[string]string
	embModel   string
}

// IndexStats summarises an index build or status check.
type IndexStats struct {
	Files           int
	Symbols         int
	Refs            int
	Reindexed       int // files re-extracted this build
	Reused          int // files reused via hash match
	Removed         int // files dropped (deleted)
	Stale           int // files whose on-disk hash differs (status only)
	SizeBytes       int64
	Embeddings      int
	EmbeddingsError string
	BuiltAt         time.Time
	DurationMs      int64
}

// IndexDir is the index directory for a repo.
func IndexDir(dir string) string {
	return filepath.Join(dir, ".localci", "index")
}

func indexPath(dir string) string { return filepath.Join(IndexDir(dir), "index.json") }
func embeddingsPath(dir string) string {
	return filepath.Join(IndexDir(dir), "embeddings.json")
}

// langOf maps a path to an index language, or "" to skip.
func langOf(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "js"
	case ".ts", ".tsx":
		return "ts"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	case ".md", ".markdown", ".txt":
		return "docs"
	}
	return ""
}

func isTestPath(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	switch {
	case strings.HasSuffix(lower, "_test.go"):
		return true
	case strings.HasPrefix(lower, "test_") && strings.HasSuffix(lower, ".py"):
		return true
	case strings.HasSuffix(lower, "_test.py"):
		return true
	case strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec."):
		return true
	case strings.Contains(path, "/__tests__/"):
		return true
	case strings.HasSuffix(lower, ".rs") && (strings.Contains(path, "/tests/") || strings.HasSuffix(lower, "_test.rs")):
		return true
	}
	return false
}

// testCandidates returns candidate test-file paths for a source file.
func testCandidates(path string) []string {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	join := func(name string) string {
		if dir == "." {
			return name
		}
		return dir + "/" + name
	}
	var out []string
	switch ext {
	case ".go":
		out = append(out, join(stem+"_test.go"))
	case ".py":
		out = append(out, join("test_"+stem+".py"), join(stem+"_test.py"))
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		for _, e := range []string{ext, ".ts", ".js", ".tsx", ".jsx"} {
			out = append(out, join(stem+".test"+e), join(stem+".spec"+e))
		}
	case ".rs":
		out = append(out, join(stem+"_test.rs"))
		if i := strings.Index(path, "/src/"); i >= 0 {
			out = append(out, path[:i]+"/tests/"+stem+".rs")
		}
		out = append(out, "tests/"+stem+".rs")
	}
	return out
}

// listRepoFiles returns repo-relative file paths to consider for
// indexing. `git ls-files` is preferred (it honours .gitignore
// exactly); a filesystem walk with basic .gitignore handling is
// the fallback for non-git directories.
func listRepoFiles(dir string) ([]string, error) {
	out, err := gitRun(dir, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
	if err == nil && len(out) > 0 {
		var files []string
		for _, p := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
			if p != "" {
				files = append(files, filepath.ToSlash(p))
			}
		}
		sort.Strings(files)
		return files, nil
	}
	return walkRepoFiles(dir)
}

type gitignoreRule struct {
	pattern string
	dirOnly bool
	negate  bool
}

func loadGitignore(dir string) []gitignoreRule {
	data, err := readBoundedFile(filepath.Join(dir, ".gitignore"), 1<<20, false)
	if err != nil {
		return nil
	}
	var rules []gitignoreRule
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := gitignoreRule{pattern: line}
		if strings.HasPrefix(line, "!") {
			r.negate = true
			r.pattern = line[1:]
		}
		if strings.HasSuffix(r.pattern, "/") {
			r.dirOnly = true
			r.pattern = strings.TrimSuffix(r.pattern, "/")
		}
		r.pattern = strings.TrimPrefix(r.pattern, "/")
		rules = append(rules, r)
	}
	return rules
}

func gitignored(rules []gitignoreRule, path string, isDir bool) bool {
	ignored := false
	for _, r := range rules {
		if r.dirOnly && !isDir && !strings.Contains(path, "/") {
			// dir pattern can still match a parent dir of a file;
			// handled by the prefix check below.
		}
		match := false
		if ok, _ := filepath.Match(r.pattern, path); ok {
			match = true
		}
		if ok, _ := filepath.Match(r.pattern, filepath.Base(path)); ok {
			match = true
		}
		if path == r.pattern || strings.HasPrefix(path, r.pattern+"/") {
			match = true
		}
		if match {
			ignored = !r.negate
		}
	}
	return ignored
}

func walkRepoFiles(dir string) ([]string, error) {
	rules := loadGitignore(dir)
	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".localci" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			if gitignored(rules, rel, true) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil // never index through symlinks
		}
		if gitignored(rules, rel, false) {
			return nil
		}
		files = append(files, rel)
		return nil
	})
	sort.Strings(files)
	return files, err
}

// indexablePath applies language, vendoring, lockfile and config
// selection to a candidate path (content checks happen later).
func indexablePath(path string, cfg Config) bool {
	if langOf(path) == "" {
		return false
	}
	if lockfileNames[filepath.Base(path)] {
		return false
	}
	for _, seg := range []string{"vendor/", "node_modules/", "third_party/", ".git/", ".localci/"} {
		if strings.HasPrefix(path, seg) || strings.Contains(path, "/"+seg) {
			return false
		}
	}
	return cfg.Included(path)
}

const maxIndexFileBytes = 512 * 1024

func contentHash(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// extractFile parses one file into its index record.
func extractFile(path, content string) *FileIndex {
	fi := &FileIndex{
		Path:   path,
		Hash:   contentHash(content),
		Lang:   langOf(path),
		IsTest: isTestPath(path),
	}
	switch fi.Lang {
	case "go":
		fi.Symbols, fi.Refs, fi.Imports, fi.Package = extractGo(path, content)
	case "js", "ts":
		fi.Symbols, fi.Refs, fi.Imports = extractJS(path, content)
	case "python":
		fi.Symbols, fi.Refs, fi.Imports = extractPython(path, content)
	case "rust":
		fi.Symbols, fi.Refs, fi.Imports, fi.Package, fi.HasInlineTests = extractRust(path, content)
	}
	for i := range fi.Symbols {
		fi.Symbols[i].File = path
		if fi.Lang == "go" || fi.Lang == "rust" {
			fi.Symbols[i].Package = fi.Package
		}
	}
	for i := range fi.Refs {
		fi.Refs[i].File = path
	}
	return fi
}

// generatedContent reports whether content carries a generated-code
// marker (same markers as review file selection).
func generatedContent(content string) bool {
	head := content
	if len(head) > 2000 {
		head = head[:2000]
	}
	for _, m := range generatedMarkers {
		if strings.Contains(head, m) {
			return true
		}
	}
	return false
}

// BuildOrRefreshIndex builds or incrementally refreshes the index
// for dir and persists it. Only files whose content hash changed
// are re-extracted. When embedder is non-nil, snippet embeddings
// are computed for new/changed snippets; an embeddings failure is
// reported in stats (and returned as err) but the lexical index is
// still saved and usable.
func BuildOrRefreshIndex(ctx context.Context, dir string, cfg Config, embedder Embedder) (*Index, IndexStats, error) {
	return buildOrRefreshIndex(ctx, dir, cfg, embedder, true)
}

// BuildOrRefreshIndexUntrusted is BuildOrRefreshIndex for PR/serve
// mode, where the checkout is attacker-controlled: a committed or
// planted .localci/index (index.json / embeddings.json) is NEVER
// trusted — not even hash-matching entries, whose symbols/refs or
// vectors could be fabricated for real file contents to poison
// retrieval and cross-file rules. The index is rebuilt from file
// contents and embeddings are recomputed. Local mode keeps the
// incremental cache (BuildOrRefreshIndex).
func BuildOrRefreshIndexUntrusted(ctx context.Context, dir string, cfg Config, embedder Embedder) (*Index, IndexStats, error) {
	return buildOrRefreshIndex(ctx, dir, cfg, embedder, false)
}

func buildOrRefreshIndex(ctx context.Context, dir string, cfg Config, embedder Embedder, trustExisting bool) (*Index, IndexStats, error) {
	start := time.Now()
	stats := IndexStats{}
	var existing *Index
	if trustExisting {
		existing, _ = LoadIndex(dir) // nil when absent/corrupt → full build
	}

	paths, err := listRepoFiles(dir)
	if err != nil {
		return nil, stats, fmt.Errorf("listing repo files: %w", err)
	}
	ix := &Index{
		Version:  indexVersion,
		BuiltAt:  time.Now(),
		HeadSHA:  HeadSHA(dir),
		Files:    map[string]*FileIndex{},
		dir:      dir,
		contents: map[string]string{},
	}
	if len(paths) > maxIndexFiles {
		paths = paths[:maxIndexFiles] // hostile/huge checkout cap
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if !indexablePath(p, cfg) {
			continue
		}
		// Bounded, symlink-refusing read: the 512KB cap is
		// enforced before the file is loaded, not after.
		content, rerr := readRepoFileBounded(dir, p, maxIndexFileBytes)
		if rerr != nil {
			continue
		}
		if strings.IndexByte(content, 0) >= 0 || generatedContent(content) {
			continue
		}
		seen[p] = true
		ix.contents[p] = content
		hash := contentHash(content)
		if existing != nil {
			if old, ok := existing.Files[p]; ok && old.Hash == hash {
				ix.Files[p] = old
				stats.Reused++
				continue
			}
		}
		ix.Files[p] = extractFile(p, content)
		stats.Reindexed++
	}
	if existing != nil {
		for p := range existing.Files {
			if !seen[p] {
				stats.Removed++
			}
		}
		ix.embeddings = existing.embeddings
		ix.embHashes = existing.embHashes
		ix.embModel = existing.embModel
	}
	ix.derive()

	var embErr error
	if embedder != nil {
		embErr = ix.refreshEmbeddings(ctx, embedder)
		if embErr != nil {
			stats.EmbeddingsError = embErr.Error()
		}
	}
	if err := ix.Save(dir); err != nil {
		return ix, stats, err
	}
	stats = ix.fillStats(stats)
	stats.DurationMs = time.Since(start).Milliseconds()
	return ix, stats, embErr
}

// BuildIndexFromContents builds an in-memory index from file
// contents (eval fixtures and tests). Nothing is persisted.
func BuildIndexFromContents(files map[string]string, cfg Config) *Index {
	ix := &Index{
		Version:  indexVersion,
		BuiltAt:  time.Now(),
		Files:    map[string]*FileIndex{},
		inMemory: true,
		contents: map[string]string{},
	}
	for p, content := range files {
		p = filepath.ToSlash(p)
		if !indexablePath(p, cfg) || generatedContent(content) {
			continue
		}
		ix.contents[p] = content
		ix.Files[p] = extractFile(p, content)
	}
	ix.derive()
	return ix
}

type embeddingsFile struct {
	Model   string                     `json:"model"`
	Vectors map[string]embeddingRecord `json:"vectors"`
}

type embeddingRecord struct {
	Hash string    `json:"hash"`
	Vec  []float64 `json:"vec"`
}

const maxIndexJSONBytes = 256 << 20

// Count caps for a persisted index: a planted/corrupt index.json
// must not exhaust memory or CPU in derive/retrieval. Generous
// for real repos; exceeding any cap rejects the index (callers
// rebuild). Embeddings get the same treatment.
const (
	maxIndexFiles      = 200000
	maxIndexSymbols    = 2000000
	maxIndexRefs       = 5000000
	maxIndexImports    = 1000000
	maxEmbeddingVecs   = 200000
	maxEmbeddingDim    = 8192
	maxEmbeddingFloats = 64000000
)

// LoadIndex reads a persisted index. Derived structures (docs,
// term frequencies) are rebuilt from file contents on disk.
func LoadIndex(dir string) (*Index, error) {
	data, err := readBoundedFile(indexPath(dir), maxIndexJSONBytes, true)
	if err != nil {
		return nil, err
	}
	var ix Index
	if err := json.Unmarshal(data, &ix); err != nil {
		return nil, fmt.Errorf("parsing index: %w", err)
	}
	if ix.Version != indexVersion {
		return nil, fmt.Errorf("index version %d, want %d (rebuild with localci index)", ix.Version, indexVersion)
	}
	if ix.Files == nil {
		return nil, fmt.Errorf("index is structurally invalid (no files map; rebuild with localci index)")
	}
	if len(ix.Files) > maxIndexFiles {
		return nil, fmt.Errorf("index has %d files, over the %d cap (rebuild with localci index)", len(ix.Files), maxIndexFiles)
	}
	symbols, refs, imports := 0, 0, 0
	for _, fi := range ix.Files {
		if fi == nil {
			continue
		}
		symbols += len(fi.Symbols)
		refs += len(fi.Refs)
		imports += len(fi.Imports)
	}
	if symbols > maxIndexSymbols || refs > maxIndexRefs || imports > maxIndexImports {
		return nil, fmt.Errorf("index counts over cap (symbols %d, refs %d, imports %d; rebuild with localci index)", symbols, refs, imports)
	}
	// Drop nil file entries from a corrupt/hand-edited index
	// instead of panicking downstream.
	for p, fi := range ix.Files {
		if fi == nil {
			delete(ix.Files, p)
			continue
		}
		if fi.Path == "" {
			fi.Path = p
		}
	}
	ix.dir = dir
	ix.contents = map[string]string{}
	if edata, err := readBoundedFile(embeddingsPath(dir), maxIndexJSONBytes, true); err == nil {
		var ef embeddingsFile
		if json.Unmarshal(edata, &ef) == nil && len(ef.Vectors) <= maxEmbeddingVecs {
			floats := 0
			oversized := false
			for _, rec := range ef.Vectors {
				floats += len(rec.Vec)
				if len(rec.Vec) > maxEmbeddingDim || floats > maxEmbeddingFloats {
					oversized = true
					break
				}
			}
			if !oversized {
				ix.embModel = ef.Model
				ix.embeddings = map[string][]float64{}
				ix.embHashes = map[string]string{}
				for id, rec := range ef.Vectors {
					ix.embeddings[id] = rec.Vec
					ix.embHashes[id] = rec.Hash
				}
			}
		}
	}
	ix.derive()
	return &ix, nil
}

// writeIndexFile writes data via tmp+rename inside the index
// dir, refusing to write through a planted symlink at the tmp
// path (rename itself replaces a symlink at the destination
// rather than following it).
func writeIndexFile(path string, data []byte) error {
	// Unpredictable temp name (a planted symlink at a predictable
	// name must not redirect the write); index holds code
	// snippets, so owner-only.
	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".index-tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	defer os.Remove(tmp)
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RemoveIndexDir deletes the repo index for a rebuild, refusing
// symlinked .localci/index components (a planted symlink must
// not turn `localci index --rebuild` into a recursive delete
// outside the repo). A symlinked final component is unlinked
// itself, never followed.
func RemoveIndexDir(dir string) error {
	target := IndexDir(dir)
	if symlinkComponent(dir, ".localci") {
		return errSymlink
	}
	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return os.Remove(target)
	}
	if symlinkComponent(dir, ".localci/index") {
		return errSymlink
	}
	return os.RemoveAll(target)
}

// Save persists the index (and embeddings when present).
func (ix *Index) Save(dir string) error {
	if _, err := ensureSafeDir(dir, ".localci/index"); err != nil {
		return err
	}
	data, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	if err := writeIndexFile(indexPath(dir), data); err != nil {
		return err
	}
	if len(ix.embeddings) > 0 {
		ef := embeddingsFile{Model: ix.embModel, Vectors: map[string]embeddingRecord{}}
		for _, doc := range ix.docs {
			if vec, ok := ix.embeddings[doc.ID]; ok {
				ef.Vectors[doc.ID] = embeddingRecord{Hash: doc.Hash, Vec: vec}
			}
		}
		edata, err := json.Marshal(ef)
		if err != nil {
			return err
		}
		if err := writeIndexFile(embeddingsPath(dir), edata); err != nil {
			return err
		}
	}
	return nil
}

// refreshEmbeddings embeds snippets whose stored vector is missing
// or stale (content hash changed). Batches of 64.
func (ix *Index) refreshEmbeddings(ctx context.Context, embedder Embedder) error {
	if ix.embeddings == nil {
		ix.embeddings = map[string][]float64{}
	}
	if ix.embHashes == nil {
		ix.embHashes = map[string]string{}
	}
	// Vectors from a different model are not comparable — drop them.
	if he, ok := embedder.(*HTTPEmbedder); ok && ix.embModel != "" && ix.embModel != he.Model {
		ix.embeddings = map[string][]float64{}
		ix.embHashes = map[string]string{}
	}
	var todo []snippet
	for _, doc := range ix.docs {
		if _, ok := ix.embeddings[doc.ID]; !ok || ix.embHashes[doc.ID] != doc.Hash {
			todo = append(todo, doc)
		}
	}
	const batch = 64
	for i := 0; i < len(todo); i += batch {
		end := i + batch
		if end > len(todo) {
			end = len(todo)
		}
		texts := make([]string, 0, end-i)
		for _, doc := range todo[i:end] {
			texts = append(texts, doc.Text)
		}
		vecs, err := embedder.Embed(ctx, texts)
		if err != nil {
			return fmt.Errorf("embedding %d snippets: %w", len(texts), err)
		}
		if len(vecs) != len(texts) {
			return fmt.Errorf("embeddings endpoint returned %d vectors for %d inputs", len(vecs), len(texts))
		}
		for j, doc := range todo[i:end] {
			ix.embeddings[doc.ID] = vecs[j]
			ix.embHashes[doc.ID] = doc.Hash
		}
	}
	if he, ok := embedder.(*HTTPEmbedder); ok {
		ix.embModel = he.Model
	}
	return nil
}

// derive builds lookup maps and BM25 documents from Files+contents.
func (ix *Index) derive() {
	ix.defs = map[string][]Symbol{}
	ix.refsByName = map[string][]Ref{}
	ix.docs = nil
	ix.docFreq = map[string]int{}
	paths := make([]string, 0, len(ix.Files))
	for p := range ix.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	totalLen := 0
	for _, p := range paths {
		fi := ix.Files[p]
		if fi == nil {
			continue
		}
		content, ok := ix.Content(p)
		// Validate persisted symbol/ref ranges against the real
		// file: clamp EndLine to the line count and drop
		// out-of-range entries, so a corrupt index degrades
		// instead of panicking or looping.
		if ok {
			lineCount := strings.Count(content, "\n") + 1
			syms := fi.Symbols[:0]
			for _, s := range fi.Symbols {
				if s.Line < 1 || s.Line > lineCount {
					continue
				}
				if s.EndLine > lineCount {
					s.EndLine = lineCount
				}
				if s.EndLine < s.Line {
					s.EndLine = s.Line
				}
				syms = append(syms, s)
			}
			fi.Symbols = syms
			refs := fi.Refs[:0]
			for _, r := range fi.Refs {
				if r.Line < 1 || r.Line > lineCount {
					continue
				}
				refs = append(refs, r)
			}
			fi.Refs = refs
		}
		for _, s := range fi.Symbols {
			ix.defs[s.Name] = append(ix.defs[s.Name], s)
		}
		for _, r := range fi.Refs {
			ix.refsByName[r.Name] = append(ix.refsByName[r.Name], r)
		}
		if !ok {
			continue
		}
		docs := snippetsFor(fi, content)
		for _, d := range docs {
			for term := range d.Terms {
				ix.docFreq[term]++
			}
			totalLen += d.Len
			ix.docs = append(ix.docs, d)
		}
	}
	if len(ix.docs) > 0 {
		ix.avgDocLen = float64(totalLen) / float64(len(ix.docs))
	}
}

// snippetsFor builds BM25 documents for one file: one per symbol
// body (capped), plus file windows for symbol-less files.
func snippetsFor(fi *FileIndex, content string) []snippet {
	lines := strings.Split(content, "\n")
	var out []snippet
	mk := func(start, end int, symbol, kind string) {
		if start < 1 {
			start = 1
		}
		if end > len(lines) {
			end = len(lines)
		}
		if end-start+1 > 80 {
			end = start + 79
		}
		if start > end {
			return
		}
		text := strings.Join(lines[start-1:end], "\n")
		terms := termFreq(text)
		n := 0
		for _, c := range terms {
			n += c
		}
		out = append(out, snippet{
			ID: fmt.Sprintf("%s:%d", fi.Path, start), File: fi.Path,
			StartLine: start, EndLine: end, Symbol: symbol, Kind: kind,
			Text: text, Terms: terms, Len: n, Hash: contentHash(text),
		})
	}
	if len(fi.Symbols) == 0 {
		// Symbol-less file (docs, scripts): 80-line windows.
		for s := 1; s <= len(lines); s += 80 {
			mk(s, s+79, "", "file")
			if len(out) >= 5 {
				break
			}
		}
		return out
	}
	for _, s := range fi.Symbols {
		mk(s.Line, s.EndLine, s.Name, "definition")
	}
	return out
}

// Content returns a file's content (in-memory map or disk, cached).
// Disk reads go through safeJoin with symlink refusal and a size
// cap, so index paths (which can come from a persisted index or
// model citations) cannot read outside the repo.
func (ix *Index) Content(path string) (string, bool) {
	if c, ok := ix.contents[path]; ok {
		return c, true
	}
	if ix.inMemory {
		return "", false
	}
	c, err := readRepoFileBounded(ix.dir, path, maxChangeFileBytes)
	if err != nil {
		return "", false
	}
	if ix.contents == nil {
		ix.contents = map[string]string{}
	}
	ix.contents[path] = c
	return c, true
}

// LineText returns the 1-based line text for an indexed file.
func (ix *Index) LineText(path string, line int) string {
	content, ok := ix.Content(path)
	if !ok || line < 1 {
		return ""
	}
	lines := strings.Split(content, "\n")
	if line > len(lines) {
		return ""
	}
	return lines[line-1]
}

// Definitions returns symbols defined with the given name.
func (ix *Index) Definitions(name string) []Symbol {
	return ix.defs[name]
}

// References returns all references to a name.
func (ix *Index) References(name string) []Ref {
	return ix.refsByName[name]
}

// refMatchesSymbol applies the name-resolution guard: a reference
// matches a symbol when names match and, for Go, the referencing
// file is in the same package directory or imports the symbol's
// package. This cuts same-name false matches across packages.
func (ix *Index) refMatchesSymbol(r Ref, s Symbol) bool {
	if r.Name != s.Name {
		return false
	}
	if r.File == s.File && r.Line == s.Line {
		return false // the definition itself
	}
	sfi := ix.Files[s.File]
	rfi := ix.Files[r.File]
	if sfi == nil || rfi == nil {
		return true
	}
	if sfi.Lang == "go" {
		if filepath.Dir(r.File) == filepath.Dir(s.File) {
			return true // same package directory
		}
		for _, imp := range rfi.Imports {
			if imp == s.Package || strings.HasSuffix(imp, "/"+s.Package) {
				return true
			}
		}
		return false
	}
	if sfi.Lang == "rust" {
		return ix.rustRefMatches(r, s, rfi)
	}
	// JS/TS/Python: same file always matches; cross-file requires
	// an import mentioning the defining module/file stem.
	if r.File == s.File {
		return true
	}
	stem := strings.TrimSuffix(filepath.Base(s.File), filepath.Ext(s.File))
	for _, imp := range rfi.Imports {
		if strings.Contains(imp, stem) {
			return true
		}
	}
	// Python package imports use dots; JS relative imports use the
	// stem. A qualifier matching the module stem also counts.
	if r.Qualifier != "" && r.Qualifier == stem {
		return true
	}
	return false
}

// rustRefMatches applies the Rust name-resolution guard: same
// file or directory, a qualifier naming the receiver type or
// module, a `use` import mentioning the module stem, receiver,
// or symbol name, or — for method calls on variables — the same
// crate when the method name has exactly one receiver index-wide.
func (ix *Index) rustRefMatches(r Ref, s Symbol, rfi *FileIndex) bool {
	// Call-form guard: a free function never matches a dot-method
	// call, and a method never matches an unqualified plain call.
	if s.Kind == SymFunc && r.Method {
		return false
	}
	if s.Kind == SymMethod && r.IsCall && !r.Method && r.Qualifier == "" {
		return false
	}
	if r.File == s.File {
		return true
	}
	stem := rustModuleStem(s.File)
	if r.Qualifier != "" && (r.Qualifier == s.Receiver || r.Qualifier == s.Trait || r.Qualifier == stem) {
		return true
	}
	if filepath.Dir(r.File) == filepath.Dir(s.File) {
		return true
	}
	for _, imp := range rfi.Imports {
		for _, seg := range strings.Split(imp, "::") {
			if seg == stem || seg == s.Name || (s.Receiver != "" && seg == s.Receiver) || (s.Trait != "" && seg == s.Trait) {
				return true
			}
		}
	}
	if s.Kind == SymMethod && rfi.Package != "" && rfi.Package == s.Package {
		receivers := map[string]bool{}
		for _, d := range ix.defs[s.Name] {
			if d.Kind == SymMethod {
				receivers[logicalReceiver(d)] = true
			}
		}
		if len(receivers) == 1 {
			return true
		}
	}
	return false
}

// CallersOf returns call-site references to a symbol that pass
// the name-resolution guard. Non-call selector references (field
// accesses, method values) are not callers.
func (ix *Index) CallersOf(s Symbol) []Ref {
	var out []Ref
	for _, r := range ix.refsByName[s.Name] {
		if !r.IsCall {
			continue
		}
		if ix.refMatchesSymbol(r, s) {
			out = append(out, r)
		}
	}
	return out
}

// TestFileFor returns the associated test file for a source path.
func (ix *Index) TestFileFor(path string) string {
	for _, cand := range testCandidates(path) {
		if _, ok := ix.Files[cand]; ok {
			return cand
		}
	}
	// Rust: integration tests are named by feature, not by source
	// stem, so fall back to reference-based association — a test
	// file in the same crate that references a symbol defined in
	// this file.
	if fi := ix.Files[path]; fi != nil && fi.Lang == "rust" {
		if tf := ix.rustReferenceTestFile(path, fi); tf != "" {
			return tf
		}
		// Rust files with an inline #[cfg(test)] module are their
		// own test association.
		if fi.HasInlineTests {
			return path
		}
	}
	return ""
}

// rustReferenceTestFile finds a test file in the same crate that
// references any symbol defined in the source file.
func (ix *Index) rustReferenceTestFile(path string, fi *FileIndex) string {
	names := map[string]bool{}
	for _, s := range fi.Symbols {
		names[s.Name] = true
	}
	if len(names) == 0 {
		return ""
	}
	var candidates []string
	for p, tf := range ix.Files {
		if tf == nil || !tf.IsTest || tf.Lang != "rust" || tf.Package != fi.Package {
			continue
		}
		for _, r := range tf.Refs {
			if names[r.Name] {
				candidates = append(candidates, p)
				break
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Strings(candidates)
	return candidates[0]
}

// ChangedSymbols returns symbols of a file whose definition span
// intersects the diff's changed lines: added lines, plus the
// new-file insertion points of removed lines. Pure-removal
// changes (a deleted guard inside a function) add no lines, but
// the enclosing function still changed — without the removal
// hints its callers never enter review context (kit Test 7,
// 5 Dec 2026: guard removed, caller passing len() invisible).
// It iterates the changed-line set (binary search per symbol)
// rather than each symbol's span, so a corrupt huge EndLine
// cannot stall it.
func (ix *Index) ChangedSymbols(fd FileDiff) []Symbol {
	fi := ix.Files[fd.Path]
	if fi == nil {
		return nil
	}
	var changed []int
	for _, al := range fd.AddedLines {
		changed = append(changed, al.Line)
	}
	for _, rl := range fd.RemovedLines {
		hint := rl.NewLineHint
		if hint < 1 {
			hint = 1
		}
		changed = append(changed, hint)
	}
	sort.Ints(changed)
	var out []Symbol
	for _, s := range fi.Symbols {
		i := sort.Search(len(changed), func(i int) bool { return changed[i] >= s.Line })
		if i < len(changed) && changed[i] <= s.EndLine {
			out = append(out, s)
		}
	}
	return out
}

func (ix *Index) fillStats(stats IndexStats) IndexStats {
	stats.Files = len(ix.Files)
	stats.BuiltAt = ix.BuiltAt
	for _, fi := range ix.Files {
		stats.Symbols += len(fi.Symbols)
		stats.Refs += len(fi.Refs)
	}
	stats.Embeddings = len(ix.embeddings)
	if ix.dir != "" {
		if info, err := os.Stat(indexPath(ix.dir)); err == nil {
			stats.SizeBytes = info.Size()
		}
	}
	return stats
}

// Stats returns current index statistics.
func (ix *Index) Stats() IndexStats {
	return ix.fillStats(IndexStats{})
}

// IndexStatus reports index state without rebuilding: whether an
// index exists, its stats, and how many files are stale (hash
// differs from disk, deleted, or newly indexable).
func IndexStatus(dir string, cfg Config) (IndexStats, bool, error) {
	ix, err := LoadIndex(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return IndexStats{}, false, nil
		}
		return IndexStats{}, false, err
	}
	stats := ix.Stats()
	paths, err := listRepoFiles(dir)
	if err != nil {
		return stats, true, err
	}
	current := map[string]bool{}
	for _, p := range paths {
		if !indexablePath(p, cfg) {
			continue
		}
		content, rerr := readRepoFileBounded(dir, p, maxIndexFileBytes)
		if rerr != nil {
			continue
		}
		if strings.IndexByte(content, 0) >= 0 || generatedContent(content) {
			continue
		}
		current[p] = true
		if old, ok := ix.Files[p]; !ok || old.Hash != contentHash(content) {
			stats.Stale++
		}
	}
	for p := range ix.Files {
		if !current[p] {
			stats.Stale++
		}
	}
	return stats, true, nil
}

// FormatIndexStats renders stats for the CLI.
func FormatIndexStats(stats IndexStats) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Index: %d file(s), %d symbol(s), %d reference(s)\n",
		stats.Files, stats.Symbols, stats.Refs))
	if stats.Reindexed > 0 || stats.Reused > 0 || stats.Removed > 0 {
		b.WriteString(fmt.Sprintf("Refresh: %d re-indexed, %d reused, %d removed\n",
			stats.Reindexed, stats.Reused, stats.Removed))
	}
	if stats.Stale > 0 {
		b.WriteString(fmt.Sprintf("Stale: %d file(s) changed since last build (run `localci index` to refresh)\n", stats.Stale))
	}
	if !stats.BuiltAt.IsZero() {
		b.WriteString("Built: " + stats.BuiltAt.Format("2006-01-02 15:04:05") + "\n")
	}
	if stats.SizeBytes > 0 {
		b.WriteString(fmt.Sprintf("Size: %d bytes (.localci/index/index.json)\n", stats.SizeBytes))
	}
	if stats.Embeddings > 0 {
		b.WriteString(fmt.Sprintf("Embeddings: %d snippet vector(s)\n", stats.Embeddings))
	}
	if stats.DurationMs > 0 {
		b.WriteString(fmt.Sprintf("Build time: %d ms\n", stats.DurationMs))
	}
	return b.String()
}

// --- tokenisation -------------------------------------------------

var wordRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

var stopwords = map[string]bool{
	"the": true, "a": true, "an": true, "and": true, "or": true,
	"if": true, "else": true, "for": true, "while": true, "return": true,
	"func": true, "var": true, "const": true, "type": true, "struct": true,
	"interface": true, "package": true, "import": true, "go": true,
	"defer": true, "range": true, "switch": true, "case": true,
	"break": true, "continue": true, "nil": true, "true": true,
	"false": true, "err": true, "error": true, "string": true,
	"int": true, "bool": true, "byte": true, "len": true, "make": true,
	"new": true, "this": true, "self": true, "def": true, "class": true,
	"function": true, "let": true, "async": true, "await": true,
	"from": true, "in": true, "of": true, "to": true, "is": true,
	"not": true, "with": true, "as": true, "on": true, "by": true,
	"at": true, "it": true, "be": true, "do": true, "no": true,
}

// splitIdent splits an identifier into lowercase parts on
// snake_case and camelCase boundaries.
func splitIdent(word string) []string {
	var parts []string
	for _, seg := range strings.Split(word, "_") {
		if seg == "" {
			continue
		}
		start := 0
		runes := []rune(seg)
		for i := 1; i < len(runes); i++ {
			prev, cur := runes[i-1], runes[i]
			boundary := (isLower(prev) && isUpper(cur)) ||
				(isUpper(prev) && isUpper(cur) && i+1 < len(runes) && isLower(runes[i+1]))
			if boundary {
				parts = append(parts, strings.ToLower(string(runes[start:i])))
				start = i
			}
		}
		parts = append(parts, strings.ToLower(string(runes[start:])))
	}
	return parts
}

func isLower(r rune) bool { return r >= 'a' && r <= 'z' }
func isUpper(r rune) bool { return r >= 'A' && r <= 'Z' }

// tokenize extracts index terms from text: whole identifiers
// (lowercased) plus their split parts, stopwords removed.
func tokenize(text string) []string {
	var out []string
	for _, w := range wordRe.FindAllString(text, -1) {
		lower := strings.ToLower(w)
		if len(lower) >= 2 && !stopwords[lower] {
			out = append(out, lower)
		}
		for _, p := range splitIdent(w) {
			if len(p) >= 2 && p != lower && !stopwords[p] {
				out = append(out, p)
			}
		}
	}
	return out
}

func termFreq(text string) map[string]int {
	tf := map[string]int{}
	for _, t := range tokenize(text) {
		tf[t]++
	}
	return tf
}

// --- Go extraction ------------------------------------------------

func exprString(expr ast.Expr) string {
	var b strings.Builder
	if err := format.Node(&b, token.NewFileSet(), expr); err != nil {
		return "?"
	}
	return b.String()
}

func fieldTypes(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		t := exprString(f.Type)
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			out = append(out, t)
		}
	}
	return out
}

// goSignature renders a canonical type-only signature:
// "(string, int) (error)". Parameter names are excluded so a
// rename-only change does not count as a signature change.
func goSignature(ft *ast.FuncType) string {
	sig := "(" + strings.Join(fieldTypes(ft.Params), ", ") + ")"
	results := fieldTypes(ft.Results)
	switch len(results) {
	case 0:
	case 1:
		sig += " " + results[0]
	default:
		sig += " (" + strings.Join(results, ", ") + ")"
	}
	return sig
}

func receiverBase(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	t := recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	switch e := t.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr: // generic receiver Store[T]
		if id, ok := e.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.IndexListExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func extractGo(path, content string) (symbols []Symbol, refs []Ref, imports []string, pkg string) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, content, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, nil, nil, ""
	}
	pkg = file.Name.Name
	line := func(p token.Pos) int { return fset.Position(p).Line }
	for _, imp := range file.Imports {
		imports = append(imports, strings.Trim(imp.Path.Value, `"`))
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			kind := SymFunc
			recv := receiverBase(d.Recv)
			if recv != "" {
				kind = SymMethod
			}
			symbols = append(symbols, Symbol{
				Name: d.Name.Name, Kind: kind, Line: line(d.Pos()),
				EndLine: line(d.End()), Signature: goSignature(d.Type),
				Receiver: recv, Exported: ast.IsExported(d.Name.Name),
			})
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					symbols = append(symbols, Symbol{
						Name: sp.Name.Name, Kind: SymType, Line: line(sp.Pos()),
						EndLine: line(sp.End()), Exported: ast.IsExported(sp.Name.Name),
					})
				case *ast.ValueSpec:
					for _, name := range sp.Names {
						symbols = append(symbols, Symbol{
							Name: name.Name, Kind: SymVar, Line: line(name.Pos()),
							EndLine: line(sp.End()), Exported: ast.IsExported(name.Name),
						})
					}
				}
			}
		}
	}
	// Selector call sites first, so selector refs can be marked
	// IsCall (field accesses are references, not callers).
	callSelectors := map[token.Pos]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				callSelectors[sel.Pos()] = true
			}
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := node.X.(*ast.Ident); ok {
				refs = append(refs, Ref{Name: node.Sel.Name, Qualifier: id.Name, Line: line(node.Pos()), IsCall: callSelectors[node.Pos()]})
			}
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok {
				refs = append(refs, Ref{Name: id.Name, Line: line(node.Pos()), IsCall: true})
			}
		case *ast.CompositeLit:
			if id, ok := node.Type.(*ast.Ident); ok {
				refs = append(refs, Ref{Name: id.Name, Line: line(node.Pos())})
			}
		}
		return true
	})
	return symbols, refs, imports, pkg
}

// --- JS/TS extraction ---------------------------------------------

var (
	jsFuncRe       = regexp.MustCompile(`^\s*(export\s+)?(default\s+)?(async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)`)
	jsClassRe      = regexp.MustCompile(`^\s*(export\s+)?(default\s+)?(abstract\s+)?class\s+([A-Za-z_$][\w$]*)`)
	jsAssignRe     = regexp.MustCompile(`^\s*(export\s+)?(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(async\s*)?(\(|function\b|[A-Za-z_$][\w$]*\s*=>)`)
	jsExportRe     = regexp.MustCompile(`^\s*(export\s+)(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=`)
	jsExportListRe = regexp.MustCompile(`export\s*\{([^}]*)\}`)
	jsImportRe     = regexp.MustCompile(`(?:from\s+|import\s+|require\(\s*)['"]([^'"]+)['"]`)
	jsCallRe       = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\(`)
	jsSelCallRe    = regexp.MustCompile(`([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(`)
)

var jsKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true,
	"return": true, "function": true, "typeof": true, "new": true,
	"await": true, "else": true, "do": true, "with": true, "delete": true,
	"void": true, "in": true, "of": true, "yield": true, "throw": true,
}

// braceEnd finds the end line of a brace-delimited body starting
// at startLine (1-based), capped.
func braceEnd(lines []string, startLine int) int {
	depth := 0
	started := false
	for ln := startLine; ln <= len(lines) && ln < startLine+300; ln++ {
		for _, ch := range lines[ln-1] {
			switch ch {
			case '{':
				depth++
				started = true
			case '}':
				depth--
				if started && depth == 0 {
					return ln
				}
			}
		}
	}
	if startLine+300 <= len(lines) {
		return startLine + 299
	}
	return len(lines)
}

func extractJS(path, content string) (symbols []Symbol, refs []Ref, imports []string) {
	lines := strings.Split(content, "\n")
	exportedNames := map[string]bool{}
	for _, m := range jsExportListRe.FindAllStringSubmatch(content, -1) {
		for _, part := range strings.Split(m[1], ",") {
			name := strings.TrimSpace(strings.Split(part, " as ")[0])
			if name != "" {
				exportedNames[name] = true
			}
		}
	}
	seen := map[string]bool{}
	add := func(s Symbol) {
		key := fmt.Sprintf("%s:%d", s.Name, s.Line)
		if seen[key] {
			return
		}
		seen[key] = true
		if exportedNames[s.Name] {
			s.Exported = true
		}
		symbols = append(symbols, s)
	}
	for i, ln := range lines {
		lineNo := i + 1
		if m := jsFuncRe.FindStringSubmatch(ln); m != nil {
			add(Symbol{Name: m[4], Kind: SymFunc, Line: lineNo,
				EndLine: braceEnd(lines, lineNo), Exported: m[1] != ""})
			continue
		}
		if m := jsClassRe.FindStringSubmatch(ln); m != nil {
			add(Symbol{Name: m[4], Kind: SymClass, Line: lineNo,
				EndLine: braceEnd(lines, lineNo), Exported: m[1] != ""})
			continue
		}
		if m := jsAssignRe.FindStringSubmatch(ln); m != nil {
			add(Symbol{Name: m[3], Kind: SymFunc, Line: lineNo,
				EndLine: braceEnd(lines, lineNo), Exported: m[1] != ""})
			continue
		}
		if m := jsExportRe.FindStringSubmatch(ln); m != nil {
			add(Symbol{Name: m[3], Kind: SymVar, Line: lineNo, EndLine: lineNo, Exported: true})
		}
	}
	for _, m := range jsImportRe.FindAllStringSubmatch(content, -1) {
		imports = append(imports, m[1])
	}
	for i, ln := range lines {
		lineNo := i + 1
		selSpans := jsSelCallRe.FindAllStringSubmatchIndex(ln, -1)
		selNames := map[int]bool{}
		for _, sp := range selSpans {
			name := ln[sp[4]:sp[5]]
			qual := ln[sp[2]:sp[3]]
			refs = append(refs, Ref{Name: name, Qualifier: qual, Line: lineNo, IsCall: true})
			selNames[sp[4]] = true
		}
		for _, sp := range jsCallRe.FindAllStringSubmatchIndex(ln, -1) {
			name := ln[sp[2]:sp[3]]
			if jsKeywords[name] || selNames[sp[2]] {
				continue
			}
			if sp[2] > 0 && ln[sp[2]-1] == '.' {
				continue
			}
			refs = append(refs, Ref{Name: name, Line: lineNo, IsCall: true})
		}
	}
	return symbols, refs, imports
}

// --- Python extraction --------------------------------------------

var (
	pyDefRe     = regexp.MustCompile(`^(\s*)(async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
	pyClassRe   = regexp.MustCompile(`^(\s*)class\s+([A-Za-z_]\w*)`)
	pyConstRe   = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)\s*=`)
	pyImportRe  = regexp.MustCompile(`^\s*(?:import|from)\s+([\w.]+)`)
	pyCallRe    = regexp.MustCompile(`([A-Za-z_]\w*)\s*\(`)
	pySelCallRe = regexp.MustCompile(`([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(`)
)

var pyKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "return": true, "def": true,
	"class": true, "print": true, "len": true, "str": true, "int": true,
	"list": true, "dict": true, "set": true, "tuple": true, "range": true,
	"isinstance": true, "type": true, "super": true, "with": true,
	"assert": true, "raise": true, "yield": true, "await": true,
}

// indentEnd finds the end line of an indented block.
func indentEnd(lines []string, startLine, indent int) int {
	end := startLine
	for ln := startLine + 1; ln <= len(lines); ln++ {
		text := lines[ln-1]
		if strings.TrimSpace(text) == "" {
			continue
		}
		ind := len(text) - len(strings.TrimLeft(text, " \t"))
		if ind <= indent {
			break
		}
		end = ln
	}
	return end
}

func extractPython(path, content string) (symbols []Symbol, refs []Ref, imports []string) {
	lines := strings.Split(content, "\n")
	for i, ln := range lines {
		lineNo := i + 1
		if m := pyClassRe.FindStringSubmatch(ln); m != nil {
			indent := len(m[1])
			symbols = append(symbols, Symbol{
				Name: m[2], Kind: SymClass, Line: lineNo,
				EndLine:  indentEnd(lines, lineNo, indent),
				Exported: !strings.HasPrefix(m[2], "_"),
			})
			continue
		}
		if m := pyDefRe.FindStringSubmatch(ln); m != nil {
			indent := len(m[1])
			kind := SymFunc
			if indent > 0 {
				kind = SymMethod
			}
			symbols = append(symbols, Symbol{
				Name: m[3], Kind: kind, Line: lineNo,
				EndLine:  indentEnd(lines, lineNo, indent),
				Exported: !strings.HasPrefix(m[3], "_"),
			})
			continue
		}
		if m := pyConstRe.FindStringSubmatch(ln); m != nil {
			symbols = append(symbols, Symbol{
				Name: m[1], Kind: SymVar, Line: lineNo, EndLine: lineNo, Exported: true,
			})
		}
		if m := pyImportRe.FindStringSubmatch(ln); m != nil {
			imports = append(imports, m[1])
		}
	}
	for i, ln := range lines {
		lineNo := i + 1
		selNames := map[int]bool{}
		for _, sp := range pySelCallRe.FindAllStringSubmatchIndex(ln, -1) {
			refs = append(refs, Ref{Name: ln[sp[4]:sp[5]], Qualifier: ln[sp[2]:sp[3]], Line: lineNo, IsCall: true})
			selNames[sp[4]] = true
		}
		for _, sp := range pyCallRe.FindAllStringSubmatchIndex(ln, -1) {
			name := ln[sp[2]:sp[3]]
			if pyKeywords[name] || selNames[sp[2]] {
				continue
			}
			if sp[2] > 0 && ln[sp[2]-1] == '.' {
				continue
			}
			refs = append(refs, Ref{Name: name, Line: lineNo, IsCall: true})
		}
	}
	return symbols, refs, imports
}
