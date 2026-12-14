package review

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Cross-file deterministic rules (Phase 2). These use the repo
// index plus base (pre-change) file versions to catch breakage a
// diff-only review cannot see: a changed exported signature with
// stale callers, a removed symbol still referenced, and exported
// API changes without a test update.
//
// Precision-first guards: unexported symbols are ignored, generated
// files never reach the index, name matching uses the package /
// import guard, ambiguous method names are skipped, and a
// variadic-append signature change (source-compatible) is not
// flagged.

var crossFileRules = []Rule{
	{"cross-file/signature-change", "cross-file", SeverityWarning, "Exported signature changed with stale callers"},
	{"cross-file/removed-symbol", "cross-file", SeverityWarning, "Removed symbol still referenced"},
	{"cross-file/missing-test-update", "cross-file", SeverityInfo, "Exported API changed without a test update"},
}

func init() {
	Rules = append(Rules, crossFileRules...)
}

// RunCrossFileRules runs the cross-file rules. base maps changed
// (and deleted) file paths to their pre-change contents; files
// without a base entry are treated as new.
func RunCrossFileRules(cs ChangeSet, ix *Index, base map[string]string) []Finding {
	if ix == nil {
		return nil
	}
	var out []Finding
	changedPaths := map[string]*FileDiff{}
	for i := range cs.Files {
		changedPaths[cs.Files[i].Path] = &cs.Files[i]
	}
	// Signature changes + removed symbols need base versions.
	paths := make([]string, 0, len(base))
	for p := range base {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		baseFI := extractFile(path, base[path])
		if generatedContent(base[path]) {
			continue
		}
		fd := changedPaths[path] // nil when the file was deleted
		out = append(out, signatureChanges(cs, ix, path, baseFI, fd)...)
		out = append(out, removedSymbols(cs, ix, path, baseFI, fd)...)
	}
	out = append(out, missingTestUpdates(cs, ix, changedPaths, base)...)
	return out
}

// staleCallers returns callers of s whose call line was not updated
// in this change set.
func staleCallers(cs ChangeSet, ix *Index, s Symbol, changedPaths map[string]*FileDiff) []Ref {
	var stale []Ref
	for _, r := range ix.CallersOf(s) {
		if fd, ok := changedPaths[r.File]; ok && fd.AddedSet()[r.Line] {
			continue // call site updated in this change
		}
		stale = append(stale, r)
	}
	return stale
}

// compatibleSignature reports whether old call sites still compile
// against the new signature: identical results and parameters
// extended only by a trailing variadic.
func compatibleSignature(oldSig, newSig string) bool {
	oldParams, oldResults := splitSignature(oldSig)
	newParams, newResults := splitSignature(newSig)
	if oldResults != newResults {
		return false
	}
	if len(newParams) != len(oldParams)+1 {
		return false
	}
	for i := range oldParams {
		if oldParams[i] != newParams[i] {
			return false
		}
	}
	return strings.HasPrefix(newParams[len(newParams)-1], "...")
}

// matchingParen returns the index of the ')' matching the '('
// at open, accounting for nesting and string literals, or -1.
func matchingParen(s string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitSignature splits "(a, b) (c)" into params and the results
// suffix string. The closing paren is found with a balanced scan
// (string-literal aware), so function-typed parameters like
// "(func(int) error) error" split correctly.
func splitSignature(sig string) ([]string, string) {
	if !strings.HasPrefix(sig, "(") {
		return nil, sig
	}
	end := matchingParen(sig, 0)
	if end < 0 {
		return nil, sig
	}
	inner := strings.TrimSpace(sig[1:end])
	var params []string
	if inner != "" {
		depth := 0
		start := 0
		for i, ch := range inner {
			switch ch {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case ',':
				if depth == 0 {
					params = append(params, strings.TrimSpace(inner[start:i]))
					start = i + 1
				}
			}
		}
		params = append(params, strings.TrimSpace(inner[start:]))
	}
	return params, strings.TrimSpace(sig[end+1:])
}

func signatureChanges(cs ChangeSet, ix *Index, path string, baseFI *FileIndex, fd *FileDiff) []Finding {
	if fd == nil || (baseFI.Lang != "go" && baseFI.Lang != "rust") {
		return nil // signature comparison needs a canonical signature (Go AST / Rust extractor)
	}
	newFI := ix.Files[path]
	if newFI == nil {
		return nil
	}
	changedPaths := map[string]*FileDiff{}
	for i := range cs.Files {
		changedPaths[cs.Files[i].Path] = &cs.Files[i]
	}
	baseByKey := map[string]Symbol{}
	baseKeyCount := map[string]int{}
	for _, s := range baseFI.Symbols {
		baseByKey[s.Key()] = s
		baseKeyCount[s.Key()]++
	}
	// Duplicate definitions of one key in a file (Rust cfg
	// variants of the same item) cannot be resolved name-based:
	// skip those symbols rather than guess which variant changed.
	newKeyCount := map[string]int{}
	for _, s := range newFI.Symbols {
		newKeyCount[s.Key()]++
	}
	// Ambiguous method names (same name, different receivers in
	// this package) cannot be resolved name-based — skip them.
	// The ambiguity set is package-wide: receivers declared in
	// sibling files of the same package directory count too.
	// Rust method calls resolve through variables across modules
	// and crates, so the Rust ambiguity set is index-wide.
	methodNames := map[string]map[string]bool{}
	pkgDir := filepath.Dir(path)
	for p, fi := range ix.Files {
		if fi == nil || (baseFI.Lang != "rust" && filepath.Dir(p) != pkgDir) {
			continue
		}
		for _, s := range fi.Symbols {
			if s.Kind == SymMethod {
				if methodNames[s.Name] == nil {
					methodNames[s.Name] = map[string]bool{}
				}
				methodNames[s.Name][logicalReceiver(s)] = true
			}
		}
	}
	var out []Finding
	for _, ns := range newFI.Symbols {
		if !ns.Exported || (ns.Kind != SymFunc && ns.Kind != SymMethod) {
			continue
		}
		bs, ok := baseByKey[ns.Key()]
		if !ok || !bs.Exported {
			continue
		}
		if newKeyCount[ns.Key()] > 1 || baseKeyCount[ns.Key()] > 1 {
			continue
		}
		if bs.Signature == ns.Signature || compatibleSignature(bs.Signature, ns.Signature) {
			continue
		}
		if ns.Kind == SymMethod && len(methodNames[ns.Name]) > 1 {
			continue
		}
		stale := staleCallers(cs, ix, ns, changedPaths)
		if len(stale) == 0 {
			continue
		}
		locs := make([]string, 0, len(stale))
		for _, r := range stale {
			locs = append(locs, fmt.Sprintf("%s:%d", r.File, r.Line))
		}
		shown := locs
		if len(shown) > 3 {
			shown = append(shown[:3], fmt.Sprintf("+%d more", len(locs)-3))
		}
		title := fmt.Sprintf("Signature of %s changed from %s to %s; %d caller(s) not updated: %s",
			ns.Key(), bs.Signature, ns.Signature, len(stale), strings.Join(shown, ", "))
		f := ruleFinding(ruleByID("cross-file/signature-change"), *fd, ns.Line, fd.LineText(ns.Line), title)
		f.ContextOnly = !fd.AddedSet()[ns.Line]
		out = append(out, f)
	}
	return out
}

// symbolStillExists reports whether a symbol with the same key
// still exists in the index in the same package directory (moved
// between files is not a removal).
func symbolStillExists(ix *Index, base Symbol) bool {
	for _, s := range ix.defs[base.Name] {
		if s.Key() != base.Key() {
			continue
		}
		// Rust symbols move freely between modules of one crate.
		if strings.HasSuffix(base.File, ".rs") {
			if base.Package != "" && s.Package == base.Package {
				return true
			}
			continue
		}
		if filepath.Dir(s.File) == filepath.Dir(base.File) {
			return true
		}
	}
	return false
}

// matchBaseRef applies the name-resolution guard for a base
// (pre-change) symbol, using the base file's package.
func matchBaseRef(ix *Index, r Ref, base Symbol, baseFI *FileIndex) bool {
	if r.Name != base.Name {
		return false
	}
	rfi := ix.Files[r.File]
	if rfi == nil {
		return true
	}
	if baseFI.Lang == "go" {
		if filepath.Dir(r.File) == filepath.Dir(base.File) {
			return true
		}
		for _, imp := range rfi.Imports {
			if imp == baseFI.Package || strings.HasSuffix(imp, "/"+baseFI.Package) {
				return true
			}
		}
		return false
	}
	if baseFI.Lang == "rust" {
		if base.Kind == SymFunc && r.Method {
			return false
		}
		if base.Kind == SymMethod && r.IsCall && !r.Method && r.Qualifier == "" {
			return false
		}
		if r.File == base.File || filepath.Dir(r.File) == filepath.Dir(base.File) {
			return true
		}
		stem := rustModuleStem(base.File)
		if r.Qualifier != "" && (r.Qualifier == base.Receiver || r.Qualifier == base.Trait || r.Qualifier == stem) {
			return true
		}
		for _, imp := range rfi.Imports {
			for _, seg := range strings.Split(imp, "::") {
				if seg == stem || seg == base.Name || (base.Receiver != "" && seg == base.Receiver) || (base.Trait != "" && seg == base.Trait) {
					return true
				}
			}
		}
		return false
	}
	if r.File == base.File {
		return true
	}
	stem := strings.TrimSuffix(filepath.Base(base.File), filepath.Ext(base.File))
	for _, imp := range rfi.Imports {
		if strings.Contains(imp, stem) {
			return true
		}
	}
	return r.Qualifier != "" && r.Qualifier == stem
}

func removedSymbols(cs ChangeSet, ix *Index, path string, baseFI *FileIndex, fd *FileDiff) []Finding {
	newKeys := map[string]bool{}
	if newFI := ix.Files[path]; newFI != nil {
		for _, s := range newFI.Symbols {
			newKeys[s.Key()] = true
		}
	}
	changedPaths := map[string]*FileDiff{}
	for i := range cs.Files {
		changedPaths[cs.Files[i].Path] = &cs.Files[i]
	}
	var out []Finding
	for _, bs := range baseFI.Symbols {
		if !bs.Exported || newKeys[bs.Key()] {
			continue
		}
		if symbolStillExists(ix, bs) {
			continue
		}
		// Group matching references by file; one finding per file
		// anchored at its first reference.
		byFile := map[string][]Ref{}
		var order []string
		for _, r := range ix.refsByName[bs.Name] {
			if !matchBaseRef(ix, r, bs, baseFI) {
				continue
			}
			if _, ok := byFile[r.File]; !ok {
				order = append(order, r.File)
			}
			byFile[r.File] = append(byFile[r.File], r)
		}
		sort.Strings(order)
		for _, file := range order {
			refs := byFile[file]
			first := refs[0]
			evidence := ix.LineText(file, first.Line)
			if evidence == "" {
				continue
			}
			title := fmt.Sprintf("%s was removed in %s but is still referenced here", bs.Key(), path)
			if len(refs) > 1 {
				title += fmt.Sprintf(" (%d references in this file)", len(refs))
			}
			f := Finding{
				File: file, Line: first.Line, Severity: SeverityWarning, Confidence: 0.9,
				Category: "cross-file", Title: title, Evidence: RedactSecrets(strings.TrimSpace(evidence)),
				Source: "rule:cross-file/removed-symbol", State: StateConfirmed,
			}
			f.ContextOnly = true
			if cfd, ok := changedPaths[file]; ok && cfd.AddedSet()[first.Line] {
				f.ContextOnly = false
			}
			f.ComputeID()
			out = append(out, f)
		}
	}
	return out
}

// apiDeltaSymbols returns the exported changed symbols that
// represent an API delta worth a test update. With a base version
// available, a func/method counts only when its canonical
// signature actually changed (body-only edits and pure renames
// with an identical signature are noise — kit probe 3), or when
// it is a genuinely new exported symbol. Symbols without a
// canonical signature (types, vars) keep the span-change signal,
// and with no base version the span-change signal is used as
// before.
func apiDeltaSymbols(ix *Index, fd FileDiff, base map[string]string) []Symbol {
	var changed []Symbol
	for _, s := range ix.ChangedSymbols(fd) {
		if s.Exported {
			changed = append(changed, s)
		}
	}
	baseContent, haveBase := base[fd.Path]
	if !haveBase || len(changed) == 0 {
		return changed
	}
	baseFI := extractFile(fd.Path, baseContent)
	baseByKey := map[string]Symbol{}
	for _, s := range baseFI.Symbols {
		baseByKey[s.Key()] = s
	}
	newKeys := map[string]bool{}
	if fi := ix.Files[fd.Path]; fi != nil {
		for _, s := range fi.Symbols {
			newKeys[s.Key()] = true
		}
	}
	var out []Symbol
	for _, s := range changed {
		if s.Kind != SymFunc && s.Kind != SymMethod {
			out = append(out, s)
			continue
		}
		if bs, ok := baseByKey[s.Key()]; ok {
			if bs.Signature != s.Signature {
				out = append(out, s)
			}
			continue
		}
		// New key: a pure rename keeps the identical signature
		// under a vanished base key — not an API delta. Anything
		// else is a new exported symbol.
		renamed := false
		if s.Signature != "" {
			for _, bs := range baseFI.Symbols {
				if bs.Kind == s.Kind && bs.Receiver == s.Receiver &&
					bs.Signature == s.Signature && !newKeys[bs.Key()] {
					renamed = true
					break
				}
			}
		}
		if !renamed {
			out = append(out, s)
		}
	}
	return out
}

func missingTestUpdates(cs ChangeSet, ix *Index, changedPaths map[string]*FileDiff, base map[string]string) []Finding {
	var out []Finding
	for _, fd := range cs.Files {
		if fd.IsNew || isTestPath(fd.Path) {
			continue
		}
		testPath := ix.TestFileFor(fd.Path)
		if testPath == "" {
			continue
		}
		if _, inDiff := changedPaths[testPath]; inDiff {
			continue
		}
		changed := apiDeltaSymbols(ix, fd, base)
		if len(changed) == 0 {
			continue
		}
		names := make([]string, 0, len(changed))
		for _, s := range changed {
			names = append(names, s.Key())
		}
		if len(names) > 3 {
			names = append(names[:3], fmt.Sprintf("+%d more", len(names)-3))
		}
		title := fmt.Sprintf("Exported API changed (%s) but %s was not updated", strings.Join(names, ", "), testPath)
		f := ruleFinding(ruleByID("cross-file/missing-test-update"), fd, changed[0].Line, fd.LineText(changed[0].Line), title)
		// Anchored at the symbol definition: only inline-postable
		// when that line is itself in the diff.
		f.ContextOnly = !fd.AddedSet()[changed[0].Line]
		f.ComputeID()
		out = append(out, f)
	}
	return out
}
