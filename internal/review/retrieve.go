package review

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
)

// Context retrieval (Phase 2): for each review chunk, pull related
// code from the repo index — definitions of symbols the chunk uses,
// direct callers of changed functions, associated tests, and the
// top-k most similar snippets (BM25 lexical ranking, blended with
// embedding similarity when vectors are available) — plus recent
// commit subjects for the file. The result is a delimited
// "Repository context" block injected into the model prompt under
// a token budget.

// ContextBlock is retrieved context for one chunk.
type ContextBlock struct {
	Text     string
	Files    []string // files cited in the block (evidence may reference these)
	Snippets int
}

// estimateTokens approximates token count as chars/4 — good enough
// for budgeting; the budget is a guardrail, not an exact meter.
func estimateTokens(s string) int {
	return len(s)/4 + 1
}

type scoredSnippet struct {
	doc   snippet
	score float64
	why   string
	// priority orders assembly under the token budget: direct
	// callers (0) are the highest-value context and are never
	// crowded out by definitions (1), tests (2) or similar
	// code (3) — the budget trims similar code first.
	priority int
}

// bm25Score scores one document against query term frequencies.
func (ix *Index) bm25Score(doc snippet, queryTF map[string]int) float64 {
	const k1, b = 1.2, 0.75
	n := float64(len(ix.docs))
	score := 0.0
	dl := float64(doc.Len)
	for term, qtf := range queryTF {
		df := float64(ix.docFreq[term])
		if df == 0 {
			continue
		}
		idf := math.Log(1 + (n-df+0.5)/(df+0.5))
		tf := float64(doc.Terms[term])
		if tf == 0 {
			continue
		}
		score += idf * (tf * (k1 + 1)) / (tf + k1*(1-b+b*dl/ix.avgDocLen)) * float64(qtf)
	}
	return score
}

// rankSimilar returns the top-k snippets by blended BM25 +
// embedding similarity, excluding the given snippet IDs. When a
// query vector is available, scores are normalised per signal and
// blended 50/50; otherwise BM25 alone decides.
func (ix *Index) rankSimilar(queryTF map[string]int, queryVec []float64, k int, exclude map[string]bool) []scoredSnippet {
	var scored []scoredSnippet
	maxBM25 := 0.0
	for _, doc := range ix.docs {
		if exclude[doc.ID] {
			continue
		}
		s := ix.bm25Score(doc, queryTF)
		if s > maxBM25 {
			maxBM25 = s
		}
		scored = append(scored, scoredSnippet{doc: doc, score: s, why: "similar code"})
	}
	if len(queryVec) > 0 && len(ix.embeddings) > 0 {
		for i := range scored {
			bm := 0.0
			if maxBM25 > 0 {
				bm = scored[i].score / maxBM25
			}
			cos := 0.0
			if vec, ok := ix.embeddings[scored[i].doc.ID]; ok {
				cos = cosine(queryVec, vec)
				if cos < 0 {
					cos = 0
				}
			}
			scored[i].score = 0.5*bm + 0.5*cos
		}
	}
	sort.SliceStable(scored, func(i, j int) bool { return scored[i].score > scored[j].score })
	var out []scoredSnippet
	for _, s := range scored {
		if s.score <= 0 {
			break
		}
		out = append(out, s)
		if len(out) >= k {
			break
		}
	}
	return out
}

// RetrieveContext builds the context block for one chunk. embedder
// may be nil (lexical only). history holds recent commit subjects
// for the chunk's file (may be empty).
func RetrieveContext(ctx context.Context, ix *Index, fd FileDiff, chunk Chunk, cfg Config, embedder Embedder, history []string) ContextBlock {
	if ix == nil || !cfg.Context.Enabled {
		return ContextBlock{}
	}
	budget := cfg.ContextBudget()
	var picked []scoredSnippet
	used := map[string]bool{} // snippet IDs already picked
	addDoc := func(doc snippet, why string, priority int) {
		if used[doc.ID] {
			return
		}
		used[doc.ID] = true
		picked = append(picked, scoredSnippet{doc: doc, why: why, priority: priority})
	}
	docBySymbol := func(s Symbol) (snippet, bool) {
		id := fmt.Sprintf("%s:%d", s.File, s.Line)
		for _, d := range ix.docs {
			if d.ID == id {
				return d, true
			}
		}
		return snippet{}, false
	}

	// 1. Definitions of symbols used in the chunk, guarded by
	// the same package/import name-resolution as cross-file
	// rules: an unrelated same-named definition in another
	// package is not context for this chunk. Candidates are
	// ranked same-package first, then by BM25 relevance, so the
	// token budget is spent in relevance order.
	usedNames := map[string]bool{}
	for _, w := range wordRe.FindAllString(chunk.Text, -1) {
		usedNames[w] = true
	}
	queryTF := termFreq(chunk.Text)
	guardedDef := func(name string, s Symbol) bool {
		// A real reference from the chunk's file that resolves
		// to this definition.
		if fi := ix.Files[fd.Path]; fi != nil {
			for _, r := range fi.Refs {
				if r.Name == name && r.Line >= chunk.StartLine && r.Line <= chunk.EndLine && ix.refMatchesSymbol(r, s) {
					return true
				}
			}
		}
		// Fallback guard for names used without a recorded ref
		// (variables, types): same file or same package dir.
		if s.File == fd.Path {
			return true
		}
		sfi := ix.Files[s.File]
		if sfi != nil && sfi.Lang == "go" && dirOf(s.File) == dirOf(fd.Path) {
			return true
		}
		return false
	}
	type defCand struct {
		sym  Symbol
		name string
		doc  snippet
	}
	var defCands []defCand
	guardedByNameFile := map[string]bool{}
	for name := range usedNames {
		for _, s := range ix.defs[name] {
			if s.File == fd.Path && s.Line >= chunk.StartLine && s.Line <= chunk.EndLine {
				continue
			}
			if !guardedDef(name, s) {
				continue
			}
			guardedByNameFile[name+"|"+s.File] = true
			if doc, ok := docBySymbol(s); ok {
				defCands = append(defCands, defCand{sym: s, name: name, doc: doc})
			}
		}
	}
	sort.SliceStable(defCands, func(i, j int) bool {
		sameI := dirOf(defCands[i].sym.File) == dirOf(fd.Path)
		sameJ := dirOf(defCands[j].sym.File) == dirOf(fd.Path)
		if sameI != sameJ {
			return sameI
		}
		return ix.bm25Score(defCands[i].doc, queryTF) > ix.bm25Score(defCands[j].doc, queryTF)
	})
	for _, c := range defCands {
		addDoc(c.doc, "definition of "+c.name, 1)
	}

	// 2. Direct callers of changed functions. Caller snippets
	// are windowed on the call line so budget truncation can
	// never cut the call itself out of the section.
	for _, s := range ix.ChangedSymbols(fd) {
		if s.Kind != SymFunc && s.Kind != SymMethod {
			continue
		}
		for _, r := range ix.CallersOf(s) {
			if r.File == fd.Path && r.Line >= chunk.StartLine && r.Line <= chunk.EndLine {
				continue
			}
			if doc, ok := ix.docAround(r.File, r.Line); ok {
				addDoc(windowDoc(doc, r.Line, 10), "calls "+s.Name, 0)
			}
		}
	}

	// 3. Associated tests.
	if testPath := ix.TestFileFor(fd.Path); testPath != "" {
		if doc, ok := ix.docAround(testPath, 1); ok {
			addDoc(doc, "tests for "+fd.Path, 2)
		}
	}

	// 4. Top-k similar snippets (BM25, blended with embeddings).
	// Definition snippets for names used in the chunk must pass
	// the same guard as step 1 — similarity alone does not make
	// an unrelated same-named definition relevant.
	var queryVec []float64
	if embedder != nil && len(ix.embeddings) > 0 {
		if vecs, err := embedder.Embed(ctx, []string{chunk.Text}); err == nil && len(vecs) == 1 {
			queryVec = vecs[0]
		}
		// Embedding failure degrades to lexical-only, silently:
		// context is an enhancement, never a review blocker.
	}
	for _, s := range ix.rankSimilar(queryTF, queryVec, cfg.Context.MaxSnippets, used) {
		if s.doc.Symbol != "" && usedNames[s.doc.Symbol] && !guardedByNameFile[s.doc.Symbol+"|"+s.doc.File] {
			continue
		}
		addDoc(s.doc, s.why, 3)
	}

	// Assemble under the token budget, highest priority first:
	// direct callers are guaranteed a section (truncated around
	// the call line if needed); similar code is trimmed first.
	sort.SliceStable(picked, func(i, j int) bool { return picked[i].priority < picked[j].priority })
	var b strings.Builder
	b.WriteString("Repository context (related code from this repo — NOT part of the diff; line numbers are real file lines):\n")
	filesSeen := map[string]bool{}
	var files []string
	snippets := 0
	for _, p := range picked {
		header := fmt.Sprintf("\n--- %s (%s) ---\n", p.doc.File, p.why)
		section := header + renumber(p.doc)
		if estimateTokens(b.String()+section) > budget {
			// Try a truncated version before giving up on it.
			section = truncateSection(header, p.doc, budget-estimateTokens(b.String()))
			if section == "" {
				continue
			}
		}
		b.WriteString(section)
		snippets++
		if !filesSeen[p.doc.File] {
			filesSeen[p.doc.File] = true
			files = append(files, p.doc.File)
		}
	}
	if len(history) > 0 {
		hist := fmt.Sprintf("\nRecent commits touching %s:\n", fd.Path)
		for _, h := range history {
			hist += "- " + h + "\n"
		}
		if estimateTokens(b.String()+hist) <= budget {
			b.WriteString(hist)
		}
	}
	if snippets == 0 && len(history) == 0 {
		return ContextBlock{}
	}
	return ContextBlock{Text: b.String(), Files: files, Snippets: snippets}
}

// renumber renders a snippet with its real file line numbers.
func renumber(doc snippet) string {
	lines := strings.Split(doc.Text, "\n")
	var b strings.Builder
	for i, l := range lines {
		b.WriteString(fmt.Sprintf("%d: %s\n", doc.StartLine+i, l))
	}
	return b.String()
}

// truncateSection cuts a snippet section to fit the remaining
// token budget, keeping whole lines. Returns "" when nothing fits.
func truncateSection(header string, doc snippet, budgetTokens int) string {
	if budgetTokens <= estimateTokens(header)+10 {
		return ""
	}
	lines := strings.Split(doc.Text, "\n")
	var b strings.Builder
	b.WriteString(header)
	kept := 0
	for i, l := range lines {
		line := fmt.Sprintf("%d: %s\n", doc.StartLine+i, l)
		if estimateTokens(b.String()+line) > budgetTokens {
			break
		}
		b.WriteString(line)
		kept++
	}
	if kept == 0 {
		return ""
	}
	if kept < len(lines) {
		b.WriteString("... (truncated)\n")
	}
	return b.String()
}

func dirOf(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[:i]
	}
	return "."
}

// windowDoc narrows a snippet to ±radius lines around focusLine
// (a call site), so the focus line survives budget truncation.
func windowDoc(doc snippet, focusLine, radius int) snippet {
	lines := strings.Split(doc.Text, "\n")
	if len(lines) <= 2*radius+1 {
		return doc
	}
	idx := focusLine - doc.StartLine
	if idx < 0 {
		idx = 0
	}
	if idx >= len(lines) {
		idx = len(lines) - 1
	}
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + radius + 1
	if end > len(lines) {
		end = len(lines)
	}
	out := doc
	out.Text = strings.Join(lines[start:end], "\n")
	out.StartLine = doc.StartLine + start
	out.EndLine = doc.StartLine + end - 1
	return out
}

// docAround returns a snippet window around a line (the containing
// symbol snippet when one exists, else a ±6-line window).
func (ix *Index) docAround(path string, line int) (snippet, bool) {
	if line < 1 {
		line = 1
	}
	for _, d := range ix.docs {
		if d.File == path && line >= d.StartLine && line <= d.EndLine {
			return d, true
		}
	}
	content, ok := ix.Content(path)
	if !ok {
		return snippet{}, false
	}
	lines := strings.Split(content, "\n")
	if line > len(lines) {
		line = len(lines)
	}
	start := line - 6
	if start < 1 {
		start = 1
	}
	end := line + 6
	if end > len(lines) {
		end = len(lines)
	}
	if start > end {
		return snippet{}, false
	}
	text := strings.Join(lines[start-1:end], "\n")
	return snippet{
		ID: fmt.Sprintf("%s:%d", path, start), File: path,
		StartLine: start, EndLine: end, Kind: "window",
		Text: text, Terms: termFreq(text), Len: len(tokenize(text)),
		Hash: contentHash(text),
	}, true
}
