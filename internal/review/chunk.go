package review

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

// Chunk is one review unit sent to the model: a bounded slice of a
// file containing some added lines, with line numbers preserved.
type Chunk struct {
	File       string
	StartLine  int
	EndLine    int
	Text       string // lines StartLine..EndLine, each prefixed "N: "
	AddedLines []int
	// RemovedLines holds old-file line numbers of removed lines
	// shown in a removal chunk (pure-removal changes are reviewed
	// too: deleting an auth check must not be invisible).
	RemovedLines []int
}

// maxChunkBytes caps one chunk's text; longer chunks are
// truncated at a line boundary with an explicit marker.
const maxChunkBytes = 64 * 1024

func capChunkText(text string) string {
	if len(text) <= maxChunkBytes {
		return text
	}
	cut := text[:maxChunkBytes]
	if idx := strings.LastIndexByte(cut, '\n'); idx > 0 {
		cut = cut[:idx+1]
	}
	return cut + "... (chunk truncated at 64KB)\n"
}

// MaxChunkLines bounds chunk size by model tier. Small models get
// function-sized chunks and a tighter context budget.
func MaxChunkLines(tier string) int {
	if tier == ModelTierSmall {
		return 120
	}
	return 400
}

// ChunkFile splits a file diff into review chunks. For Go files the
// chunks are bounded by function declarations (go/parser); other
// languages use windows around added lines. Removed lines get
// their own chunks (with new-file context around the removal
// point) so pure-removal changes are model-reviewed too.
func ChunkFile(fd FileDiff, tier string) []Chunk {
	maxLines := MaxChunkLines(tier)
	var chunks []Chunk
	if len(fd.AddedLines) > 0 {
		if fd.Content != "" && strings.HasSuffix(fd.Path, ".go") {
			chunks = chunkGo(fd, maxLines)
		}
		if len(chunks) == 0 && fd.Content != "" {
			chunks = chunkWindows(fd, maxLines)
		}
		if len(chunks) == 0 && fd.Content == "" {
			// Diff without a checkout: chunk the added lines
			// themselves so the model still sees the change.
			chunks = chunkAddedOnly(fd, maxLines)
		}
	}
	chunks = append(chunks, removalChunks(fd, maxLines)...)
	sort.SliceStable(chunks, func(i, j int) bool { return chunks[i].StartLine < chunks[j].StartLine })
	return chunks
}

// chunkAddedOnly builds chunks from added-line text alone (no
// file content available).
func chunkAddedOnly(fd FileDiff, maxLines int) []Chunk {
	if maxLines < 1 {
		maxLines = 1
	}
	var chunks []Chunk
	for i := 0; i < len(fd.AddedLines); i += maxLines {
		end := i + maxLines
		if end > len(fd.AddedLines) {
			end = len(fd.AddedLines)
		}
		batch := fd.AddedLines[i:end]
		var b strings.Builder
		var lines []int
		for _, al := range batch {
			b.WriteString(itoa(al.Line))
			b.WriteString(": ")
			b.WriteString(al.Text)
			b.WriteString("\n")
			lines = append(lines, al.Line)
		}
		chunks = append(chunks, Chunk{
			File: fd.Path, StartLine: batch[0].Line, EndLine: batch[len(batch)-1].Line,
			Text: capChunkText(b.String()), AddedLines: lines,
		})
	}
	return chunks
}

// removalChunks groups removed lines into chunks anchored at
// their new-file insertion points, with ±10 lines of new-file
// context and the removed text (old numbering, "-" prefixed).
func removalChunks(fd FileDiff, maxLines int) []Chunk {
	if len(fd.RemovedLines) == 0 {
		return nil
	}
	if maxLines < 1 {
		maxLines = 1
	}
	total := fd.TotalLines()
	type group struct {
		hint    int
		removed []RemovedLine
	}
	var groups []group
	for _, rl := range fd.RemovedLines {
		hint := rl.NewLineHint
		if hint < 1 {
			hint = 1
		}
		if len(groups) > 0 && hint-groups[len(groups)-1].hint <= 20 {
			groups[len(groups)-1].removed = append(groups[len(groups)-1].removed, rl)
			continue
		}
		groups = append(groups, group{hint: hint, removed: []RemovedLine{rl}})
	}
	var chunks []Chunk
	for _, g := range groups {
		start, end := g.hint-10, g.hint+10
		if start < 1 {
			start = 1
		}
		if total > 0 && end > total {
			end = total
		}
		if end < start {
			end = start
		}
		if end-start+1 > maxLines {
			end = start + maxLines - 1
		}
		var b strings.Builder
		if fd.Content != "" {
			b.WriteString(numberedLines(fd.Content, start, end))
		}
		b.WriteString("Removed lines (old file numbering, deleted by this change):\n")
		var oldLines []int
		for _, rl := range g.removed {
			b.WriteString("-")
			b.WriteString(itoa(rl.Line))
			b.WriteString(": ")
			b.WriteString(rl.Text)
			b.WriteString("\n")
			oldLines = append(oldLines, rl.Line)
		}
		chunks = append(chunks, Chunk{
			File: fd.Path, StartLine: start, EndLine: end,
			Text: capChunkText(b.String()), RemovedLines: oldLines,
		})
	}
	return chunks
}

type lineSpan struct{ start, end int }

func chunkGo(fd FileDiff, maxLines int) []Chunk {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fd.Path, fd.Content, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	var funcs []lineSpan
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			funcs = append(funcs, lineSpan{
				fset.Position(fn.Pos()).Line,
				fset.Position(fn.End()).Line,
			})
		}
	}
	if len(funcs) == 0 {
		return nil
	}
	added := fd.AddedSet()
	covered := map[int]bool{}
	var chunks []Chunk
	for _, fn := range funcs {
		var addedIn []int
		for ln := fn.start; ln <= fn.end; ln++ {
			if added[ln] {
				addedIn = append(addedIn, ln)
				covered[ln] = true
			}
		}
		if len(addedIn) == 0 {
			continue
		}
		chunks = append(chunks, splitChunk(fd, fn.start, fn.end, addedIn, maxLines)...)
	}
	// Added lines outside any function (package-level vars, imports):
	// cover them with tight windows clipped at function boundaries so
	// chunks never overlap (overlap would duplicate model calls).
	var rest []int
	for ln := range added {
		if !covered[ln] {
			rest = append(rest, ln)
		}
	}
	if len(rest) > 0 {
		sort.Ints(rest)
		chunks = append(chunks, clippedWindows(fd, rest, funcs, maxLines)...)
	}
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].StartLine < chunks[j].StartLine })
	return chunks
}

// clippedWindows builds ±3-line windows around rest lines, clipped
// so they never cross into a function span. Merged windows are
// split to maxLines like every other chunk path.
func clippedWindows(fd FileDiff, rest []int, funcs []lineSpan, maxLines int) []Chunk {
	total := strings.Count(fd.Content, "\n") + 1
	type win struct {
		start, end int
		added      []int
	}
	var wins []win
	for _, ln := range rest {
		s, e := ln-3, ln+3
		if s < 1 {
			s = 1
		}
		if e > total {
			e = total
		}
		for _, fn := range funcs {
			if s < fn.start && e >= fn.start {
				e = fn.start - 1
			}
			if e > fn.end && s <= fn.end {
				s = fn.end + 1
			}
		}
		if s > e {
			s, e = ln, ln
		}
		// Merge with previous window when adjacent/overlapping.
		if len(wins) > 0 && s <= wins[len(wins)-1].end+1 {
			prev := &wins[len(wins)-1]
			if e > prev.end {
				prev.end = e
			}
			prev.added = append(prev.added, ln)
			continue
		}
		wins = append(wins, win{start: s, end: e, added: []int{ln}})
	}
	var chunks []Chunk
	for _, w := range wins {
		chunks = append(chunks, splitChunk(fd, w.start, w.end, w.added, maxLines)...)
	}
	return chunks
}

func chunkWindows(fd FileDiff, maxLines int) []Chunk {
	var lines []int
	for _, al := range fd.AddedLines {
		lines = append(lines, al.Line)
	}
	sort.Ints(lines)
	return windowChunks(fd, lines, maxLines)
}

// windowChunks groups added lines into ±10-line windows, merging
// overlaps, then splits to maxLines.
func windowChunks(fd FileDiff, added []int, maxLines int) []Chunk {
	if len(added) == 0 {
		return nil
	}
	total := strings.Count(fd.Content, "\n") + 1
	type win struct{ start, end int }
	var wins []win
	for _, ln := range added {
		s, e := ln-10, ln+10
		if s < 1 {
			s = 1
		}
		if e > total {
			e = total
		}
		if len(wins) > 0 && s <= wins[len(wins)-1].end+1 {
			if e > wins[len(wins)-1].end {
				wins[len(wins)-1].end = e
			}
		} else {
			wins = append(wins, win{s, e})
		}
	}
	addedSet := fd.AddedSet()
	var chunks []Chunk
	for _, w := range wins {
		var in []int
		for ln := w.start; ln <= w.end; ln++ {
			if addedSet[ln] {
				in = append(in, ln)
			}
		}
		chunks = append(chunks, splitChunk(fd, w.start, w.end, in, maxLines)...)
	}
	return chunks
}

func splitChunk(fd FileDiff, start, end int, added []int, maxLines int) []Chunk {
	if maxLines < 1 {
		maxLines = 1
	}
	if start < 1 {
		start = 1
	}
	var chunks []Chunk
	for s := start; s <= end; s += maxLines {
		e := s + maxLines - 1
		if e > end {
			e = end
		}
		var in []int
		for _, ln := range added {
			if ln >= s && ln <= e {
				in = append(in, ln)
			}
		}
		if len(in) == 0 {
			continue // never send a chunk with no added lines
		}
		chunks = append(chunks, Chunk{
			File:       fd.Path,
			StartLine:  s,
			EndLine:    e,
			Text:       capChunkText(numberedLines(fd.Content, s, e)),
			AddedLines: in,
		})
	}
	return chunks
}

func numberedLines(content string, start, end int) string {
	if start < 1 {
		start = 1
	}
	if end < start {
		return ""
	}
	lines := strings.Split(content, "\n")
	var b strings.Builder
	for ln := start; ln <= end && ln <= len(lines); ln++ {
		b.WriteString(itoa(ln))
		b.WriteString(": ")
		b.WriteString(lines[ln-1])
		b.WriteString("\n")
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
