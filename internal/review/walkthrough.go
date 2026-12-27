package review

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Walkthrough data (Phase 3): the per-file change summary, the
// Mermaid change diagram, the review-effort estimate, and the
// files-needing-attention list that enrich the PR walkthrough
// comment and the terminal header. Everything here is
// deterministic (index + diff); model-written file summaries are
// layered on top when a Summarizer provider is available.

// Summarizer is implemented by providers that can write one-line
// per-file change summaries.
type Summarizer interface {
	SummarizeFile(ctx context.Context, req FileSummaryRequest) (string, error)
}

// FileSummaryRequest asks for one file's change summary.
type FileSummaryRequest struct {
	Path     string
	Added    int
	Removed  int
	Symbols  []string
	DiffText string // numbered added lines (bounded)
}

// BuildChangeSummary computes the deterministic per-file summary
// entries for a change set.
func BuildChangeSummary(cs ChangeSet, ix *Index, findings []Finding) []FileSummary {
	findingsByFile := map[string]int{}
	criticalByFile := map[string]bool{}
	for _, f := range findings {
		findingsByFile[f.File]++
		if f.State == StateConfirmed && f.Severity == SeverityCritical {
			criticalByFile[f.File] = true
		}
	}
	var out []FileSummary
	for _, fd := range cs.Files {
		fs := FileSummary{
			Path:      fd.Path,
			Added:     len(fd.AddedLines),
			Removed:   fd.Removed,
			Untracked: fd.Untracked,
			Findings:  findingsByFile[fd.Path],
		}
		if ix != nil {
			for _, s := range ix.ChangedSymbols(fd) {
				fs.Symbols = append(fs.Symbols, s.Key())
			}
		}
		if SensitivePath(fd.Path) || criticalByFile[fd.Path] {
			fs.Risk = "high"
		}
		fs.Summary = deterministicFileSummary(fs)
		out = append(out, fs)
	}
	for _, p := range cs.DeletedFiles {
		out = append(out, FileSummary{Path: p, Summary: "file deleted"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func deterministicFileSummary(fs FileSummary) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("+%d/-%d lines", fs.Added, fs.Removed))
	if len(fs.Symbols) > 0 {
		names := fs.Symbols
		shown := names
		if len(shown) > 4 {
			shown = append(append([]string{}, shown[:4]...), fmt.Sprintf("+%d more", len(names)-4))
		}
		b.WriteString("; changed: " + strings.Join(shown, ", "))
	}
	if fs.Risk == "high" {
		b.WriteString("; high-risk path")
	}
	if fs.Untracked {
		b.WriteString("; new untracked file (not yet added to git)")
	}
	return b.String()
}

// ApplyModelSummaries replaces deterministic summaries with
// model-written ones where the provider can produce them. A
// summariser failure keeps the deterministic text — summaries
// are presentation, never a blocker.
func ApplyModelSummaries(ctx context.Context, s Summarizer, cs ChangeSet, summaries []FileSummary) []FileSummary {
	if s == nil {
		return summaries
	}
	byPath := map[string]*FileDiff{}
	for i := range cs.Files {
		byPath[cs.Files[i].Path] = &cs.Files[i]
	}
	out := append([]FileSummary{}, summaries...)
	for i := range out {
		fd := byPath[out[i].Path]
		if fd == nil {
			continue
		}
		var diffText strings.Builder
		for _, al := range fd.AddedLines {
			diffText.WriteString(fmt.Sprintf("%d: %s\n", al.Line, al.Text))
			if diffText.Len() > 4000 {
				break
			}
		}
		text, err := s.SummarizeFile(ctx, FileSummaryRequest{
			Path: out[i].Path, Added: out[i].Added, Removed: out[i].Removed,
			Symbols: out[i].Symbols, DiffText: diffText.String(),
		})
		if err == nil && strings.TrimSpace(text) != "" {
			out[i].Summary = firstLine(strings.TrimSpace(text))
		}
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

// EffortEstimate returns a heuristic review-time estimate in
// minutes: a per-tier base plus size and finding load. It is a
// planning hint, not a measurement.
func EffortEstimate(cs ChangeSet, findings []Finding) int {
	base := 5
	switch cs.Tier {
	case TierLite:
		base = 15
	case TierFull:
		base = 30
	}
	minutes := base + cs.TotalAdded/10 + len(findings)*2
	if minutes > 120 {
		minutes = 120
	}
	if minutes < 1 {
		minutes = 1
	}
	return minutes
}

// AttentionFiles lists files a reviewer should look at first:
// sensitive paths, migrations, and files with critical findings.
func AttentionFiles(cs ChangeSet, findings []Finding) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, f := range findings {
		if f.State == StateConfirmed && f.Severity == SeverityCritical {
			add(f.File)
		}
	}
	for _, fd := range cs.Files {
		if SensitivePath(fd.Path) {
			add(fd.Path)
		}
	}
	sort.Strings(out)
	return out
}

// --- Mermaid diagram ----------------------------------------------

const maxDiagramNodes = 15

var mermaidIDRe = regexp.MustCompile(`[^A-Za-z0-9_]`)

func mermaidID(s string) string {
	return "n_" + mermaidIDRe.ReplaceAllString(s, "_")
}

func mermaidLabel(s string) string {
	s = sanitizeMarkdownInline(s)
	s = strings.ReplaceAll(s, "\"", "'")
	s = strings.ReplaceAll(s, "[", "(")
	s = strings.ReplaceAll(s, "]", ")")
	return s
}

// MermaidDiagram builds a flowchart of the change from the symbol
// graph: changed symbols plus their in-diff callers/callees.
// Deterministic (index data only, no model). Returns "" for
// trivial diffs or when there are no edges to draw. Node count
// is capped at maxDiagramNodes, changed symbols first.
func MermaidDiagram(cs ChangeSet, ix *Index) string {
	if ix == nil || cs.Tier == TierTrivial {
		return ""
	}
	changedFiles := map[string]bool{}
	for _, fd := range cs.Files {
		changedFiles[fd.Path] = true
	}
	type node struct {
		key    string // File|Key
		label  string
		file   string
		symbol Symbol
	}
	nodes := map[string]*node{}
	var order []string
	addNode := func(s Symbol) string {
		key := s.File + "|" + s.Key()
		if _, ok := nodes[key]; !ok {
			nodes[key] = &node{key: key, label: s.Key(), file: s.File, symbol: s}
			order = append(order, key)
		}
		return key
	}
	// Changed symbols first (they win the node budget).
	var changed []Symbol
	for _, fd := range cs.Files {
		changed = append(changed, ix.ChangedSymbols(fd)...)
	}
	if len(changed) == 0 {
		return ""
	}
	for _, s := range changed {
		addNode(s)
	}
	type edge struct{ from, to string }
	edgeSet := map[edge]bool{}
	var edges []edge
	addEdge := func(from, to string) {
		e := edge{from, to}
		if from != to && !edgeSet[e] {
			edgeSet[e] = true
			edges = append(edges, e)
		}
	}
	// Caller edges: caller symbol (enclosing changed/unchanged
	// symbol at the ref site) -> changed symbol. Only refs from
	// files in the diff or refs into changed symbols count.
	enclosing := func(file string, line int) (Symbol, bool) {
		fi := ix.Files[file]
		if fi == nil {
			return Symbol{}, false
		}
		var best Symbol
		found := false
		for _, s := range fi.Symbols {
			if line >= s.Line && line <= s.EndLine {
				if !found || s.EndLine-s.Line < best.EndLine-best.Line {
					best, found = s, true
				}
			}
		}
		return best, found
	}
	for _, s := range changed {
		toKey := s.File + "|" + s.Key()
		for _, r := range ix.CallersOf(s) {
			caller, ok := enclosing(r.File, r.Line)
			if !ok {
				continue
			}
			if !changedFiles[r.File] && !changedFiles[s.File] {
				continue
			}
			fromKey := addNode(caller)
			addEdge(fromKey, toKey)
		}
		// Callee edges: symbols referenced from within the
		// changed symbol's span.
		fi := ix.Files[s.File]
		if fi == nil {
			continue
		}
		for _, r := range fi.Refs {
			if r.Line < s.Line || r.Line > s.EndLine {
				continue
			}
			for _, def := range ix.Definitions(r.Name) {
				if def.File == s.File && def.Key() == s.Key() {
					continue
				}
				if !ix.refMatchesSymbol(r, def) {
					continue
				}
				toK := addNode(def)
				addEdge(toKey, toK)
				break
			}
		}
	}
	if len(edges) == 0 {
		return ""
	}
	// Cap nodes: changed symbols rank first, then by degree.
	// (Changed symbols alone can exceed the cap; degree breaks
	// the tie so hub symbols like a shared callee survive.)
	if len(order) > maxDiagramNodes {
		degree := map[string]int{}
		for _, e := range edges {
			degree[e.from]++
			degree[e.to]++
		}
		changedKeys := map[string]bool{}
		for _, s := range changed {
			changedKeys[s.File+"|"+s.Key()] = true
		}
		ranked := append([]string{}, order...)
		sort.Slice(ranked, func(i, j int) bool {
			// Degree dominates (hub symbols must survive);
			// changed symbols get a small bonus.
			si, sj := degree[ranked[i]], degree[ranked[j]]
			if changedKeys[ranked[i]] {
				si += 5
			}
			if changedKeys[ranked[j]] {
				sj += 5
			}
			if si != sj {
				return si > sj
			}
			return ranked[i] < ranked[j]
		})
		keep := map[string]bool{}
		for _, k := range ranked[:maxDiagramNodes] {
			keep[k] = true
		}
		var keptOrder []string
		for _, k := range order {
			if keep[k] {
				keptOrder = append(keptOrder, k)
			}
		}
		order = keptOrder
		var keptEdges []edge
		for _, e := range edges {
			if keep[e.from] && keep[e.to] {
				keptEdges = append(keptEdges, e)
			}
		}
		edges = keptEdges
		if len(edges) == 0 {
			return ""
		}
	}
	sort.Strings(order)
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].from != edges[j].from {
			return edges[i].from < edges[j].from
		}
		return edges[i].to < edges[j].to
	})
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for _, k := range order {
		n := nodes[k]
		b.WriteString(fmt.Sprintf("    %s[\"%s<br/>%s\"]\n", mermaidID(k), mermaidLabel(n.label), mermaidLabel(n.file)))
	}
	for _, e := range edges {
		b.WriteString(fmt.Sprintf("    %s --> %s\n", mermaidID(e.from), mermaidID(e.to)))
	}
	return b.String()
}

// --- Walkthrough body ---------------------------------------------

// WalkthroughBody renders the summary comment with state embedded.
func WalkthroughBody(res Result, st PRState) string {
	return WalkthroughBodyLinked(res, st, "")
}

// WalkthroughBodyLinked renders the Phase 3 walkthrough: change
// summary table, Mermaid diagram, findings grouped by severity,
// pre-merge checks, effort estimate, and attention files.
// linkBase, when set, is the repo web URL prefix for file links
// (e.g. https://github.com/o/r/blob/<sha>).
func WalkthroughBodyLinked(res Result, st PRState, linkBase string) string {
	res = scrubResult(res)
	var b strings.Builder
	b.WriteString(WalkthroughMarker + "\n")
	b.WriteString("## LocalCI Review\n\n")
	if res.ReviewState == "REQUEST_CHANGES" {
		b.WriteString("**Changes requested** — see findings/checks below.\n\n")
	} else if res.ReviewState == "APPROVE" {
		b.WriteString("**Approved** — no findings, all checks pass.\n\n")
	}
	b.WriteString(sanitizeMarkdownBlock(res.Summary) + "\n")
	if res.EffortMinutes > 0 {
		b.WriteString(fmt.Sprintf("\nEstimated review effort: ~%d min (risk tier: %s)\n", res.EffortMinutes, res.Tier))
	}
	if len(res.ChangeSummary) > 0 {
		b.WriteString("\n### Changes\n\n| File | Change | Summary |\n|---|---|---|\n")
		for _, fs := range res.ChangeSummary {
			b.WriteString(fmt.Sprintf("| %s | +%d/-%d | %s |\n",
				fileLink(linkBase, fs.Path, 0), fs.Added, fs.Removed, escapeCell(fs.Summary)))
		}
	}
	if res.Diagram != "" {
		b.WriteString("\n### Change diagram\n\n```mermaid\n" + res.Diagram + "```\n")
	}
	if len(res.Attention) > 0 {
		b.WriteString("\n### Files needing attention\n\n")
		for _, p := range res.Attention {
			b.WriteString("- " + fileLink(linkBase, p, 0) + "\n")
		}
	}
	if len(res.Checks) > 0 {
		b.WriteString("\n### Pre-merge checks\n\n| Check | Result | Detail |\n|---|---|---|\n")
		for _, c := range res.Checks {
			icon := map[string]string{CheckPass: "✅ pass", CheckFail: "❌ fail", CheckSkip: "⏭️ skip"}[c.Status]
			name := c.Name
			if c.Required {
				name += " (required)"
			}
			b.WriteString(fmt.Sprintf("| %s | %s | %s |\n", name, icon, escapeCell(c.Detail)))
		}
	}
	if len(res.Findings) == 0 {
		b.WriteString("\nNo findings. ✅\n")
	} else {
		b.WriteString("\n### Findings\n")
		for _, sev := range []Severity{SeverityCritical, SeverityWarning, SeverityInfo} {
			var group []Finding
			for _, f := range res.Findings {
				if f.Severity == sev {
					group = append(group, f)
				}
			}
			if len(group) == 0 {
				continue
			}
			b.WriteString(fmt.Sprintf("\n#### %s (%d)\n\n| File | Line | Finding | Fix |\n|---|---|---|---|\n", sev, len(group)))
			for _, f := range group {
				state := ""
				if f.State == StateNeedsValidation {
					state = " (needs validation)"
				}
				fix := "—"
				switch {
				case f.FixVerified:
					fix = "✅ verified"
				case OneClickAllowed(f):
					fix = "one-click suggestion"
				case f.Suggestion != "" && f.SuggestionReady && SensitivePath(f.File):
					fix = "suggested (verification required)"
				case f.Suggestion != "":
					fix = "suggested"
				}
				b.WriteString(fmt.Sprintf("| %s | %d | %s%s | %s |\n",
					fileLink(linkBase, f.File, f.Line), f.Line, escapeCell(f.Title), state, fix))
			}
		}
	}
	if len(res.ResolvedFindings) > 0 {
		b.WriteString(fmt.Sprintf("\n### Resolved since last review (%d)\n\n", len(res.ResolvedFindings)))
		for _, f := range res.ResolvedFindings {
			b.WriteString(fmt.Sprintf("- ✅ %s:%d %s (%s)\n", sanitizeMarkdownInline(f.File), f.Line, escapeCell(f.Title), sanitizeMarkdownInline(f.Category)))
		}
	}
	for _, hint := range res.EscalationHint {
		b.WriteString("\n> " + sanitizeMarkdownInline(hint) + "\n")
	}
	b.WriteString("\n_Commands (PR author): `@localci review` · `@localci explain <finding-id>` · `@localci fix <finding-id>` · `@localci dismiss <finding-id> [note]`_\n")
	b.WriteString("\n" + stateMarker(st) + "\n")
	return b.String()
}

func escapeCell(s string) string {
	return sanitizeMarkdownInline(s)
}

// fileLink renders a markdown file link when a link base is
// known, plain path otherwise.
func fileLink(linkBase, path string, line int) string {
	// Path is repo-controlled: no comments, mentions, newlines,
	// or link-breaking brackets in the label.
	label := sanitizeMarkdownInline(strings.NewReplacer("[", "(", "]", ")").Replace(path))
	if linkBase == "" {
		return label
	}
	url := linkBase + "/" + path
	if line > 0 {
		url += fmt.Sprintf("#L%d", line)
	}
	// A path with spaces/parens would break the markdown link
	// (and could smuggle a second link): fall back to the label.
	if strings.ContainsAny(path, " \t\n()[]<>") {
		return label
	}
	return fmt.Sprintf("[%s](%s)", label, url)
}
