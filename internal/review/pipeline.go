package review

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Pipeline wires the accuracy stages together.
type Pipeline struct {
	Cfg      Config
	Provider Provider // nil = deterministic only
	Frontier Provider // routed-tier escalation target, may be nil
	Verifier Provider // defaults to Provider; frontier preferred when set
	Dir      string
	Summary  string // PR title/body context
	// Index enables Phase 2 repo context + cross-file rules.
	// Nil disables both (context is an enhancement, never a
	// blocker). BaseContents holds pre-change file versions for
	// cross-file comparison. Embedder enables semantic retrieval
	// blending when the index carries vectors.
	Index        *Index
	BaseContents map[string]string
	Embedder     Embedder
	// PRMeta carries PR/MR title/body/author for pre-merge
	// checks (empty in local mode; title/description checks
	// then skip).
	PRMeta PRMeta
	// DismissedIDs holds finding IDs dismissed via @localci
	// dismiss in CI (where learnings cannot be committed back);
	// matching findings are suppressed like learnings.
	DismissedIDs map[string]bool
	// PRMode marks a CI PR/MR review: learnings then come from
	// BaseRef (the PR head's learnings file is never trusted to
	// dismiss the PR's own findings).
	PRMode  bool
	BaseRef string
	// Notes are operator-facing trust notes (e.g. gate-config
	// changes in the PR were ignored); they surface in the
	// terminal report and walkthrough.
	Notes []string
	// ExtraLearnings are operator-trusted learnings merged with
	// the repo's (used by the serve service's central learnings
	// store: dismissals recorded by the service itself, never
	// PR-head content). The same suppression guards apply
	// (evidence-hash keying; hardcoded-secret never
	// category-suppressed).
	ExtraLearnings []Learning
}

// chunkFindings pairs model findings with the chunk (and context)
// that produced them, so evidence validation and verification can
// use the right context.
type chunkFindings struct {
	chunk    Chunk
	ctxBlock ContextBlock
	findings []Finding
}

// Run executes the full review pipeline over a change set.
func (p *Pipeline) Run(ctx context.Context, cs ChangeSet) (Result, error) {
	res := Result{Tier: cs.Tier, FilesReviewed: len(cs.Files), FilesSkipped: cs.Skipped, HeadSHA: cs.HeadSHA}
	var learnings []Learning
	var err error
	if p.PRMode {
		learnings, err = LoadLearningsPR(p.Dir, p.BaseRef)
	} else {
		learnings, err = LoadLearnings(p.Dir)
	}
	if err != nil {
		// A corrupt learnings file must not kill the review:
		// warn and continue with no learnings.
		res.EscalationHint = append(res.EscalationHint,
			"learnings file could not be loaded ("+firstLine(err.Error())+"); continuing without learnings")
		learnings = nil
		err = nil
	}
	learnings = append(learnings, p.ExtraLearnings...)

	// 1. Deterministic layer: ground truth, never second-guessed.
	det, skippedLong := RunRulesCounted(cs)
	res.SkippedLongLines = skippedLong
	// PR mode: linters must never load/execute head config or
	// head code (eslint.config.js is JavaScript). See
	// RunLintersMode for the per-linter constraints.
	det = append(det, RunLintersMode(p.Dir, cs, p.PRMode)...)
	det = append(det, RunCrossFileRules(cs, p.Index, p.BaseContents)...)
	detKeys := map[string]bool{}
	for _, f := range det {
		detKeys[dedupeKey(f)] = true
	}

	// 2. Model layer per chunk, with retrieved repo context.
	// A provider failure degrades per chunk: other chunks still
	// review, and total provider unavailability falls back to
	// deterministic-only instead of aborting the run.
	var collected []chunkFindings
	if p.Provider != nil && !p.Cfg.NoModel {
		history := map[string][]string{}
		chunksTried, chunksOK := 0, 0
		var firstErr error
		for _, fd := range cs.Files {
			provider := p.providerFor(fd)
			if p.Index != nil && p.Dir != "" {
				history[fd.Path] = RecentCommits(p.Dir, fd.Path, 5)
			}
			for _, chunk := range ChunkFile(fd, p.Cfg.Tier) {
				chunksTried++
				block := RetrieveContext(ctx, p.Index, fd, chunk, p.Cfg, p.Embedder, history[fd.Path])
				if block.Snippets > 0 {
					res.ContextUsed = true
					res.ContextSnippets += block.Snippets
				}
				fs, err := provider.Review(ctx, ReviewRequest{
					Chunk:        chunk,
					Instructions: p.Cfg.InstructionsFor(fd.Path),
					Summary:      p.Summary,
					Context:      block.Text,
					ContextFiles: block.Files,
				})
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
				chunksOK++
				collected = append(collected, chunkFindings{chunk: chunk, ctxBlock: block, findings: capChunkFindings(fs)})
			}
			if p.Cfg.Tier == ModelTierSmall && SensitivePath(fd.Path) {
				res.EscalationHint = append(res.EscalationHint,
					fd.Path+": high-risk path reviewed with a small model — deep review recommended")
			}
		}
		if chunksTried > 0 && chunksOK == 0 {
			res.ModelUnavailable = true
			res.EscalationHint = append(res.EscalationHint,
				fmt.Sprintf("model provider unavailable (%v); deterministic findings only", firstErr))
		} else if chunksOK < chunksTried {
			res.EscalationHint = append(res.EscalationHint,
				fmt.Sprintf("model provider failed on %d of %d chunk(s) (%v); those chunks are deterministic-only", chunksTried-chunksOK, chunksTried, firstErr))
		}
	}

	// 3. Evidence validation: cited line + snippet must match
	// reality — the diff for changed files, the index for context
	// citations.
	byPath := map[string]*FileDiff{}
	for i := range cs.Files {
		byPath[cs.Files[i].Path] = &cs.Files[i]
	}
	var evidenced []evidencedFinding
	var needsValidation []Finding
	for _, cf := range collected {
		ctxFiles := map[string]bool{}
		for _, f := range cf.ctxBlock.Files {
			ctxFiles[f] = true
		}
		extra := cf.chunk.Text
		if cf.ctxBlock.Text != "" && p.Cfg.Tier != ModelTierSmall {
			// Small tier: the verifier judges evidence (claim +
			// evidence window + changed chunk). The retrieved
			// snippet dump belongs to discovery; carrying it
			// into every verdict prompt bloats small-model
			// prompts toward truncation (kit quick re-run,
			// 5 Dec 2026).
			extra += "\n" + cf.ctxBlock.Text
		}
		if len(extra) > 8000 {
			extra = extra[:8000]
		}
		for _, f := range cf.findings {
			f.Category = NormalizeCategory(f.Category, f.Title, f.Evidence)
			verdict, line, endLine := validateFindingDetailed(f, byPath, p.Index, ctxFiles)
			switch verdict {
			case evidenceOK:
				f.Line = line
				// Clamp EndLine to the validated evidence range:
				// a model-supplied end_line beyond the verbatim
				// evidence must never widen a suggestion's
				// replacement range (single-line evidence
				// clears any claimed multi-line range).
				if endLine > f.Line {
					f.EndLine = endLine
				} else {
					f.EndLine = 0
				}
				fd := byPath[f.File]
				f.ContextOnly = !(fd != nil && fd.AddedSet()[f.Line])
				evidenced = append(evidenced, evidencedFinding{f: f, extra: extra})
			case evidenceNeedsValidation:
				f.EndLine = 0 // unvalidated range never carries
				f.State = StateNeedsValidation
				f.MissingFact = "file content unavailable to verify the cited evidence"
				fd := byPath[f.File]
				f.ContextOnly = !(fd != nil && fd.AddedSet()[f.Line])
				needsValidation = append(needsValidation, f)
			default:
				res.Discarded++
			}
		}
	}
	// Dedupe before verification (verifier amplification guard):
	// the same (file|line|category) from overlapping chunks is
	// verified once.
	evidenced = dedupeEvidenced(evidenced)

	// 4. Adversarial verification (model findings only). A
	// verifier error degrades that one finding to
	// needs-validation; it never aborts the run.
	verifier := p.Verifier
	if verifier == nil {
		verifier = p.Provider
	}
	var verified []Finding
	verified = append(verified, needsValidation...)
	for _, ef := range evidenced {
		f := ef.f
		if verifier == nil {
			verified = append(verified, f)
			continue
		}
		content := ""
		if fd := byPath[f.File]; fd != nil {
			content = fd.Content
			if content == "" {
				content = fd.LineText(f.Line)
			}
		} else if p.Index != nil {
			content, _ = p.Index.Content(f.File)
		}
		verify := func() (Verdict, error) {
			if cv, ok := verifier.(ContextVerifier); ok {
				return cv.VerifyWithContext(ctx, f, content, ef.extra)
			}
			return verifier.Verify(ctx, f, content)
		}
		var v Verdict
		if fv, ok := verifier.(FramedVerifier); ok {
			// Dual framing (v0.14.4): refute + confirm, combined
			// by combineFramedVerdicts. Rejection needs both
			// framings to reject with substantiated reasons —
			// a single sceptical framing on a small model
			// fabricated refutations for 5/5 true findings in
			// the v0.14.3 kit quick re-run. A framing error
			// degrades to needs-validation, never to a verdict
			// the surviving framing reached alone (a lone
			// rejection must not drop a finding).
			refuteV, rerr := fv.VerifyFramed(ctx, f, content, ef.extra, FramingRefute)
			confirmV, cerr := fv.VerifyFramed(ctx, f, content, ef.extra, FramingConfirm)
			if rerr != nil || cerr != nil {
				err := rerr
				if err == nil {
					err = cerr
				}
				f.State = StateNeedsValidation
				f.MissingFact = "verifier unavailable: " + firstLine(err.Error())
				verified = append(verified, f)
				continue
			}
			v = combineFramedVerdicts(f, refuteV, confirmV, content)
		} else {
			var err error
			v, err = verify()
			if err != nil {
				f.State = StateNeedsValidation
				f.MissingFact = "verifier unavailable: " + firstLine(err.Error())
				verified = append(verified, f)
				continue
			}
			// Small-model rule: high-severity findings must survive twice.
			if p.Cfg.Tier == ModelTierSmall && f.Severity.Rank() >= SeverityWarning.Rank() &&
				v.Verdict == StateConfirmed {
				v2, err := verify()
				if err != nil {
					f.State = StateNeedsValidation
					f.MissingFact = "verifier unavailable on re-check: " + firstLine(err.Error())
					verified = append(verified, f)
					continue
				}
				if v2.Verdict != StateConfirmed {
					v = v2
				}
			}
			// Deterministic floor: a lone rejection citing
			// counter-evidence absent from the code does not
			// drop the finding.
			v = applyRefutationOverride(f, v, content)
		}
		switch v.Verdict {
		case StateRejected:
			res.Rejected++
		case StateNeedsValidation:
			f.State = StateNeedsValidation
			f.MissingFact = v.MissingFact
			verified = append(verified, f)
		case StateConfirmed:
			f.State = StateConfirmed
			verified = append(verified, f)
		default:
			// Unknown verdict strings are never a silent confirm.
			f.State = StateNeedsValidation
			f.MissingFact = "verifier returned an unrecognised verdict: " + v.Verdict
			verified = append(verified, f)
		}
	}

	// 5. Judge pass: dedupe, thresholds, small-model cap, learnings.
	all := append(append([]Finding{}, det...), verified...)
	// Enrich enclosing symbols and recompute stable IDs before
	// dedupe/posting (IDs no longer hash the line number).
	for i := range all {
		if all[i].Symbol == "" {
			all[i].Symbol = enclosingSymbol(p.Index, byPath, all[i])
		}
		all[i].ComputeID()
	}
	var lowConfDropped int
	res.Findings, res.Suppressed, lowConfDropped = JudgeDetailed(all, p.Cfg, detKeys, learnings)
	res.Discarded += lowConfDropped
	// CI dismissals (@localci dismiss) suppress like learnings.
	if len(p.DismissedIDs) > 0 {
		kept := res.Findings[:0]
		for _, f := range res.Findings {
			if p.DismissedIDs[f.ID] {
				res.Suppressed++
				continue
			}
			kept = append(kept, f)
		}
		res.Findings = kept
	}
	SortFindings(res.Findings)
	res.Summary = summarise(res)

	// 6. Phase 3 presentation data: suggestion readiness, change
	// summary, diagram, effort, attention files, pre-merge
	// checks, review state.
	for i := range res.Findings {
		f := &res.Findings[i]
		if f.Suggestion == "" || f.State != StateConfirmed {
			continue
		}
		content := ""
		if fd := byPath[f.File]; fd != nil {
			content = fd.Content
		} else if p.Index != nil {
			content, _ = p.Index.Content(f.File)
		}
		f.SuggestionReady = content != "" && SuggestionEvidenceOK(*f, content)
	}
	res.TotalAdded = cs.TotalAdded
	for _, fd := range cs.Files {
		res.TotalRemoved += fd.Removed
	}
	res.ChangeSummary = BuildChangeSummary(cs, p.Index, res.Findings)
	if p.Provider != nil && !p.Cfg.NoModel {
		if s, ok := p.Provider.(Summarizer); ok {
			res.ChangeSummary = ApplyModelSummaries(ctx, s, cs, res.ChangeSummary)
		}
	}
	res.Diagram = MermaidDiagram(cs, p.Index)
	res.EffortMinutes = EffortEstimate(cs, res.Findings)
	res.Attention = AttentionFiles(cs, res.Findings)
	res.Checks = RunChecks(p.Cfg, cs, p.PRMeta, p.Index, res.Findings, p.Dir)
	res.ReviewState = DecideReviewState(res, p.Cfg)
	res.EscalationHint = append(res.EscalationHint, p.Notes...)
	return res, nil
}

func (p *Pipeline) providerFor(fd FileDiff) Provider {
	if p.Cfg.Tier == ModelTierRouted && p.Frontier != nil && SensitivePath(fd.Path) {
		return p.Frontier
	}
	return p.Provider
}

func dedupeKey(f Finding) string {
	return fmt.Sprintf("%s|%d|%s", f.File, f.Line, f.Category)
}

// findingSpan returns a finding's inclusive line span.
func findingSpan(f Finding) (int, int) {
	end := f.EndLine
	if end < f.Line {
		end = f.Line
	}
	return f.Line, end
}

// spanGap returns the line distance between two findings' spans:
// 0 when they overlap, otherwise the number of lines between
// the nearer edges.
func spanGap(a, b Finding) int {
	aStart, aEnd := findingSpan(a)
	bStart, bEnd := findingSpan(b)
	if aStart <= bEnd && bStart <= aEnd {
		return 0
	}
	if aEnd < bStart {
		return bStart - aEnd
	}
	return aStart - bEnd
}

// codeTokens tokenises code for evidence comparison:
// identifiers/numbers as word tokens, maximal symbol runs as
// operator tokens (":=", "*", "(", ...).
func codeTokens(s string) []string {
	var out []string
	runes := []rune(s)
	for i := 0; i < len(runes); {
		r := runes[i]
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			i++
			continue
		}
		if isWordRune(r) {
			j := i
			for j < len(runes) && isWordRune(runes[j]) {
				j++
			}
			out = append(out, string(runes[i:j]))
			i = j
			continue
		}
		j := i
		for j < len(runes) && !isWordRune(runes[j]) && runes[j] != ' ' && runes[j] != '\t' && runes[j] != '\n' {
			j++
		}
		out = append(out, string(runes[i:j]))
		i = j
	}
	return out
}

func isWordRune(r rune) bool {
	return r == '_' || r == '$' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func isNumberToken(t string) bool {
	if t == "" {
		return false
	}
	for _, r := range t {
		if r < '0' || r > '9' {
			return r == '.' && len(t) > 1
		}
	}
	return true
}

func isSymbolToken(t string) bool {
	if t == "" {
		return false
	}
	return !isWordRune(rune(t[0]))
}

// evidenceStrongEnough reports whether evidence is a credible
// quote of lineText: normalised token overlap ≥60% of the
// evidence tokens, evidence at least 8 chars (unless it covers
// at least half the line's tokens), and every operator/number
// token in the evidence actually present in the line (a changed
// operator or number is a misquote, however many identifiers
// match). Short fragments ("db", "}", "Query") and fabricated
// tails fail.
func evidenceStrongEnough(lineText, evidence string) bool {
	ev := normalizeCode(evidence)
	if ev == "" {
		return false
	}
	lt := normalizeCode(lineText)
	if lt == "" {
		return false
	}
	if lt == ev {
		return true
	}
	evToks := codeTokens(ev)
	lineToks := codeTokens(lt)
	if len(evToks) == 0 || len(lineToks) == 0 {
		return false
	}
	lineCount := map[string]int{}
	for _, t := range lineToks {
		lineCount[t]++
	}
	matched := 0
	remaining := map[string]int{}
	for k, v := range lineCount {
		remaining[k] = v
	}
	for _, t := range evToks {
		if remaining[t] > 0 {
			matched++
			remaining[t]--
		}
		// Every distinct evidence token must actually appear in
		// the line: evidence is an exact quote, so a renamed
		// identifier, a changed operator or a fabricated number
		// is a misquote however many other tokens match.
		if lineCount[t] == 0 {
			return false
		}
	}
	overlap := float64(matched) / float64(len(evToks))
	if overlap < 0.6 {
		return false
	}
	// Short evidence must still cover at least half the line's
	// distinct tokens (a repeated identifier in the line does not
	// raise the bar).
	if len(ev) < 8 && float64(matched)/float64(len(lineCount)) < 0.5 {
		return false
	}
	return true
}

// evidenceMatches reports whether evidence matches a real line,
// accepting the secret-redacted form of the line as well: prompts
// to non-loopback providers are redacted, so a model citing
// `api_key = "***"` is citing the real line truthfully.
func evidenceMatches(lineText, evidence string) bool {
	if evidenceStrongEnough(lineText, evidence) {
		return true
	}
	redacted := RedactSecrets(lineText)
	if redacted != lineText {
		return evidenceStrongEnough(redacted, evidence)
	}
	return false
}

// maxEvidenceSpan bounds multi-line evidence: a verbatim quote
// may span at most this many consecutive lines.
const maxEvidenceSpan = 5

// evidenceRangeMatch tries to match evidence against a verbatim
// line range containing anchorLine (a model may cite the first,
// last, or a middle line of a multi-line statement). The
// single-line case keeps the token-based check; a multi-line
// span must be a verbatim contiguous quote of the range
// (whitespace-normalised) whose occurrence crosses a line
// boundary and touches the anchor line's segment — a token-bag
// match over a wider range would let a fabricated operator be
// borrowed from a neighbouring line. Smallest span wins.
// Returns the matched (start, end) line range.
func evidenceRangeMatch(getLine func(int) string, anchorLine int, evidence string) (int, int, bool) {
	if evidenceMatches(getLine(anchorLine), evidence) {
		return anchorLine, anchorLine, true
	}
	ev := normalizeCode(evidence)
	if ev == "" {
		return 0, 0, false
	}
	verbatimInRange := func(start, end int) bool {
		var segs []string
		for ln := start; ln <= end; ln++ {
			segs = append(segs, normalizeCode(getLine(ln)))
		}
		joined := strings.Join(segs, " ")
		for _, hay := range []string{joined, normalizeCode(RedactSecrets(strings.Join(segs, "\n")))} {
			idx := strings.Index(hay, ev)
			if idx < 0 {
				continue
			}
			// Segment offsets in the joined text.
			offs := make([]int, len(segs))
			off := 0
			for i, seg := range segs {
				offs[i] = off
				off += len(seg) + 1
			}
			// The quote must genuinely span lines: its
			// occurrence crosses a segment boundary (a
			// one-word quote inside a single line is the
			// single-line check's business, not this path's).
			crosses := false
			for _, b := range offs[1:] {
				if idx < b && idx+len(ev) > b {
					crosses = true
				}
			}
			if !crosses {
				continue
			}
			// The occurrence must touch the anchor line's
			// segment: evidence anchored to the cited line,
			// not merely nearby.
			ai := anchorLine - start
			aStart, aEnd := offs[ai], offs[ai]+len(segs[ai])
			if idx < aEnd && idx+len(ev) > aStart {
				return true
			}
		}
		return false
	}
	for span := 2; span <= maxEvidenceSpan; span++ {
		for start := anchorLine - span + 1; start <= anchorLine; start++ {
			if start < 1 {
				continue
			}
			end := start + span - 1
			empty := false
			for ln := start; ln <= end; ln++ {
				if getLine(ln) == "" {
					empty = true
					break
				}
			}
			if empty {
				continue
			}
			if verbatimInRange(start, end) {
				return start, end, true
			}
		}
	}
	return 0, 0, false
}

// ValidateEvidence checks a model finding against the actual file:
// the cited line must be an added line (or inside the file when the
// diff has no line info) and the evidence snippet must credibly
// match the line's real content (see evidenceStrongEnough). A
// verbatim quote spanning a short consecutive line range anchored
// at the cited line also validates (multi-line statements). This
// kills hallucinated lines and drift. Missing content no longer
// accepts anything: the diff's own added-line text is checked,
// and only a line with no checkable text at all fails here (the
// pipeline downgrades that case to needs-validation).
func ValidateEvidence(f Finding, fd *FileDiff) bool {
	if fd == nil || f.Line < 1 {
		return false
	}
	if len(fd.AddedLines) > 0 && !fd.AddedSet()[f.Line] {
		return false
	}
	lineText := fd.LineText(f.Line)
	if normalizeCode(lineText) == "" {
		return false
	}
	_, _, ok := evidenceRangeMatch(fd.LineText, f.Line, f.Evidence)
	return ok
}

// evidenceVerdict is the outcome of evidence validation.
type evidenceVerdict int

const (
	evidenceDiscard evidenceVerdict = iota
	evidenceOK
	evidenceNeedsValidation // line exists but no text to check against
)

// validateFindingDetailed checks a model finding's evidence and
// returns the verdict plus a possibly re-anchored line range
// (removal findings citing an old-file line are re-anchored to
// the removal's new-file insertion point; multi-line evidence
// returns the verbatim range it matched). Findings on added
// lines validate against the diff; findings citing a context
// file validate against the repo index — and only when that file
// was actually sent as context for the chunk.
func validateFindingDetailed(f Finding, byPath map[string]*FileDiff, ix *Index, contextFiles map[string]bool) (evidenceVerdict, int, int) {
	if fd := byPath[f.File]; fd != nil {
		// Removal evidence: the cited text was deleted, so it
		// validates against the removed line, not new content.
		for _, rl := range fd.RemovedLines {
			hint := rl.NewLineHint
			if total := fd.TotalLines(); total > 0 && hint > total {
				hint = total
			}
			if hint < 1 {
				hint = 1
			}
			if (f.Line == rl.Line || f.Line == hint) && evidenceMatches(rl.Text, f.Evidence) {
				return evidenceOK, hint, hint
			}
		}
		if len(fd.AddedLines) == 0 || fd.AddedSet()[f.Line] {
			if start, end, ok := evidenceRangeMatch(fd.LineText, f.Line, f.Evidence); ok && normalizeCode(fd.LineText(f.Line)) != "" {
				// A backward range re-anchors to its first
				// line; that line must itself be in the diff.
				if len(fd.AddedLines) > 0 && !fd.AddedSet()[start] {
					return evidenceDiscard, f.Line, f.Line
				}
				return evidenceOK, start, end
			}
			// Line exists in the diff but there is no text to
			// check the evidence against: needs-validation,
			// never a silent accept.
			if fd.AddedSet()[f.Line] && normalizeCode(fd.LineText(f.Line)) == "" {
				return evidenceNeedsValidation, f.Line, f.Line
			}
			return evidenceDiscard, f.Line, f.Line
		}
	}
	if ix == nil || f.Line < 1 || !contextFiles[f.File] {
		return evidenceDiscard, f.Line, f.Line
	}
	lineText := ix.LineText(f.File, f.Line)
	if lineText == "" {
		return evidenceDiscard, f.Line, f.Line
	}
	getLine := func(ln int) string { return ix.LineText(f.File, ln) }
	if start, end, ok := evidenceRangeMatch(getLine, f.Line, f.Evidence); ok {
		return evidenceOK, start, end
	}
	return evidenceDiscard, f.Line, f.Line
}

func validateFinding(f Finding, byPath map[string]*FileDiff, ix *Index, contextFiles map[string]bool) bool {
	v, _, _ := validateFindingDetailed(f, byPath, ix, contextFiles)
	return v == evidenceOK
}

// canonicalCategories are the categories findings may carry
// after normalisation (rule categories plus model classes).
var canonicalCategories = map[string]bool{
	"sql-injection": true, "xss": true, "nil-deref": true,
	"ignored-error": true, "race": true, "hardcoded-secret": true,
	"logic": true, "resource-leak": true, "api-misuse": true,
	"cross-file": true, "parse-error": true, "security-removal": true,
	"other": true,
}

// categoryAliases maps model-emitted category spellings to
// canonical categories.
var categoryAliases = map[string]string{
	"sqli": "sql-injection", "sql injection": "sql-injection",
	"injection": "sql-injection", "sql_injection": "sql-injection",
	"cross-site scripting": "xss", "cross site scripting": "xss",
	"cross-site-scripting": "xss",
	"secret":               "hardcoded-secret", "secrets": "hardcoded-secret",
	"hardcoded secret": "hardcoded-secret", "credential": "hardcoded-secret",
	"credentials": "hardcoded-secret", "hardcoded-secret": "hardcoded-secret",
	"null-pointer": "nil-deref", "null deref": "nil-deref",
	"nil dereference": "nil-deref", "null-dereference": "nil-deref",
	"null_pointer":   "nil-deref",
	"error handling": "ignored-error", "ignored error": "ignored-error",
	"empty catch": "ignored-error", "error-handling": "ignored-error",
	"concurrency": "race", "data race": "race", "thread-safety": "race",
	"thread safety": "race", "race condition": "race",
	"resource leak": "resource-leak", "leak": "resource-leak",
	"api misuse": "api-misuse", "cross file": "cross-file",
	"bug": "logic", "correctness": "logic", "logic error": "logic",
	"style": "other", "formatting": "other", "documentation": "other",
	"maintainability": "other", "performance": "other",
}

// NormalizeCategory maps a model category to a canonical one.
// The generic "security" category is resolved from the title /
// evidence where mappable (SQL, XSS, secrets, ...); anything
// unknown becomes "other".
func NormalizeCategory(category, title, evidence string) string {
	c := strings.ToLower(strings.TrimSpace(category))
	if canonicalCategories[c] {
		return c
	}
	if mapped, ok := categoryAliases[c]; ok {
		return mapped
	}
	if c == "security" || c == "vulnerability" || c == "vuln" {
		text := strings.ToLower(title + " " + evidence)
		switch {
		case strings.Contains(text, "sql") || strings.Contains(text, "injection"):
			return "sql-injection"
		case strings.Contains(text, "xss") || strings.Contains(text, "cross-site") || strings.Contains(text, "innerhtml"):
			return "xss"
		case strings.Contains(text, "secret") || strings.Contains(text, "credential") || strings.Contains(text, "password") || strings.Contains(text, "api key") || strings.Contains(text, "api_key"):
			return "hardcoded-secret"
		case strings.Contains(text, "race") || strings.Contains(text, "concurren"):
			return "race"
		case strings.Contains(text, "nil") || strings.Contains(text, "null"):
			return "nil-deref"
		}
		return "other"
	}
	return "other"
}

// capChunkFindings dedupes one chunk's model findings by
// (file|line|category) and caps the chunk at 50 findings,
// keeping the highest severity/confidence — the verifier
// amplification guard.
func capChunkFindings(fs []Finding) []Finding {
	const maxPerChunk = 50
	byKey := map[string]Finding{}
	var order []string
	for _, f := range fs {
		f.Category = NormalizeCategory(f.Category, f.Title, f.Evidence)
		key := dedupeKey(f)
		if existing, ok := byKey[key]; ok {
			byKey[key] = mergeFindings(existing, f)
			continue
		}
		byKey[key] = f
		order = append(order, key)
	}
	out := make([]Finding, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	if len(out) > maxPerChunk {
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Severity.Rank() != out[j].Severity.Rank() {
				return out[i].Severity.Rank() > out[j].Severity.Rank()
			}
			return out[i].Confidence > out[j].Confidence
		})
		out = out[:maxPerChunk]
	}
	return out
}

// evidencedFinding pairs a finding with the chunk/context text
// its verifier should see.
type evidencedFinding struct {
	f     Finding
	extra string
}

// dedupeEvidenced removes duplicate evidenced findings (same
// file|line|category from overlapping chunks) before
// verification, keeping the stronger copy.
func dedupeEvidenced(in []evidencedFinding) []evidencedFinding {
	byKey := map[string]int{}
	var out []evidencedFinding
	for _, ef := range in {
		key := dedupeKey(ef.f)
		if idx, ok := byKey[key]; ok {
			out[idx].f = mergeFindings(out[idx].f, ef.f)
			continue
		}
		byKey[key] = len(out)
		out = append(out, ef)
	}
	return out
}

// mergeFindings merges two findings for the same issue: severity
// is the max of the two, the deterministic title/category wins
// when present, a confirmed state wins over needs-validation,
// and a suggestion is never lost.
func mergeFindings(a, b Finding) Finding {
	winner, loser := a, b
	if betterFinding(b, a) {
		winner, loser = b, a
	}
	merged := winner
	if loser.Severity.Rank() > merged.Severity.Rank() {
		merged.Severity = loser.Severity
	}
	if loser.Confidence > merged.Confidence {
		merged.Confidence = loser.Confidence
	}
	// Deterministic title wins over a model title.
	det := merged
	if loser.Source != "model" && merged.Source == "model" {
		det = loser
	}
	if det.Source != "model" && det.Title != "" {
		merged.Title = det.Title
		merged.Category = det.Category
	}
	if merged.State != StateConfirmed && loser.State == StateConfirmed {
		merged.State = StateConfirmed
		merged.MissingFact = ""
	}
	if merged.Suggestion == "" && loser.Suggestion != "" {
		merged.Suggestion = loser.Suggestion
		// The suggestion replaces exactly the range its own
		// evidence validated: carry that range only when the
		// anchors agree, never widen the winner's range.
		if loser.Line == merged.Line {
			merged.EndLine = loser.EndLine
		} else {
			merged.EndLine = 0
		}
	}
	if merged.Symbol == "" {
		merged.Symbol = loser.Symbol
	}
	merged.ComputeID()
	return merged
}

// Judge applies dedupe, confidence thresholds, the small-model
// severity cap, and learnings suppression. It returns kept
// findings and the suppressed count.
func Judge(findings []Finding, cfg Config, detKeys map[string]bool, learnings []Learning) ([]Finding, int) {
	kept, suppressed, _ := JudgeDetailed(findings, cfg, detKeys, learnings)
	return kept, suppressed
}

// JudgeDetailed is Judge plus the count of model findings
// discarded by the confidence floor (which applies to
// needs-validation findings too, not just confirmed ones).
func JudgeDetailed(findings []Finding, cfg Config, detKeys map[string]bool, learnings []Learning) ([]Finding, int, int) {
	byKey := map[string]Finding{}
	var order []string
	for _, f := range findings {
		if f.Source == "model" {
			f.Category = NormalizeCategory(f.Category, f.Title, f.Evidence)
		}
		key := dedupeKey(f)
		if existing, ok := byKey[key]; ok {
			byKey[key] = mergeFindings(existing, f)
			continue
		}
		byKey[key] = f
		order = append(order, key)
	}
	// Cross-line merge: a deterministic finding and a model
	// finding of the same category whose line spans overlap or
	// sit within 2 lines in one file describe the same issue
	// from different anchors (e.g. SQL build line vs sink line,
	// or a multi-line statement). The merged finding keeps the
	// rule's severity and wording. The model's fix is carried
	// only when the rule anchor lies inside the model's span,
	// so the suggestion replaces exactly the range its evidence
	// validated against; otherwise a model suggestion anchored
	// elsewhere is dropped rather than mis-applied.
	for _, key := range order {
		f := byKey[key]
		if f.Source != "model" {
			continue
		}
		for _, otherKey := range order {
			if otherKey == key {
				continue
			}
			o, ok := byKey[otherKey]
			if !ok || o.Source == "model" || o.File != f.File || o.Category != f.Category {
				continue
			}
			if spanGap(o, f) <= 2 {
				merged := mergeFindings(o, f)
				merged.Severity = o.Severity
				merged.Title = o.Title
				merged.Category = o.Category
				fStart, fEnd := findingSpan(f)
				if f.Suggestion != "" && o.Line >= fStart && o.Line <= fEnd {
					// Rule anchor inside the model's
					// statement span: carry the model
					// fix over its validated range.
					merged.Line = fStart
					merged.EndLine = fEnd
					merged.Evidence = f.Evidence
					merged.Suggestion = f.Suggestion
				} else {
					merged.Line = o.Line
					merged.EndLine = o.EndLine
					merged.Evidence = o.Evidence
					if f.Line != o.Line {
						merged.Suggestion = o.Suggestion
					}
				}
				merged.ComputeID()
				byKey[otherKey] = merged
				delete(byKey, key)
				break
			}
		}
	}
	var kept []Finding
	suppressed := 0
	lowConf := 0
	// Deterministic severity by dedupe key, for the small-tier
	// enrichment cap below.
	detSev := map[string]Severity{}
	for _, f := range findings {
		if f.Source == "model" {
			continue
		}
		k := dedupeKey(f)
		if cur, ok := detSev[k]; !ok || f.Severity.Rank() > cur.Rank() {
			detSev[k] = f.Severity
		}
	}
	for _, key := range order {
		f, ok := byKey[key]
		if !ok {
			continue
		}
		if f.Source == "model" && f.Confidence < cfg.MinConfidence {
			lowConf++
			continue
		}
		// Small-model severity cap: model-only criticals become
		// warnings unless deterministic evidence backs them.
		if cfg.Tier == ModelTierSmall && f.Source == "model" &&
			f.Severity == SeverityCritical && !detKeys[key] {
			f.Severity = SeverityWarning
		}
		// Small-tier enrichment cap: deterministic severity is
		// rule-owned. A small model may enrich a rule finding
		// (fix suggestion, confidence) but must not escalate
		// its severity above the rule's — mergeFindings takes
		// the max, so a model critical merged into a rule
		// warning would otherwise gate as critical on small-
		// model say-so (kit quick re-run, 5 Dec 2026: two
		// warnings bumped to critical at 0.95).
		if cfg.Tier == ModelTierSmall {
			if ds, ok := detSev[key]; ok && f.Severity.Rank() > ds.Rank() {
				f.Severity = ds
			}
		}
		if Suppressed(f, learnings) {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed, lowConf
}

func betterFinding(a, b Finding) bool {
	aDet := a.Source != "model"
	bDet := b.Source != "model"
	if aDet != bDet {
		return aDet
	}
	if a.Severity.Rank() != b.Severity.Rank() {
		return a.Severity.Rank() > b.Severity.Rank()
	}
	return a.Confidence > b.Confidence
}

// enclosingSymbol returns the name of the smallest symbol whose
// span contains the finding's line, via the index when present
// and a Go AST scan otherwise.
func enclosingSymbol(ix *Index, byPath map[string]*FileDiff, f Finding) string {
	if ix != nil {
		if fi := ix.Files[f.File]; fi != nil {
			best := ""
			bestSpan := 0
			for _, s := range fi.Symbols {
				if f.Line >= s.Line && f.Line <= s.EndLine {
					span := s.EndLine - s.Line
					if best == "" || span < bestSpan {
						best, bestSpan = s.Key(), span
					}
				}
			}
			if best != "" {
				return best
			}
		}
	}
	if fd := byPath[f.File]; fd != nil && strings.HasSuffix(f.File, ".go") && fd.Content != "" {
		return goEnclosingSymbol(fd.Content, f.Line)
	}
	return ""
}

// SortFindings orders findings by file, then severity desc, then line.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Severity.Rank() != fs[j].Severity.Rank() {
			return fs[i].Severity.Rank() > fs[j].Severity.Rank()
		}
		return fs[i].Line < fs[j].Line
	})
}

// RefreshSummary recomputes a result's summary line after its
// findings changed outside the pipeline (e.g. a dismissal
// applied in the CLI command flow).
func RefreshSummary(res *Result) {
	res.Summary = summarise(*res)
}

func summarise(res Result) string {
	var crit, warn, info, needs int
	for _, f := range res.Findings {
		if f.State == StateNeedsValidation {
			needs++
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			crit++
		case SeverityWarning:
			warn++
		case SeverityInfo:
			info++
		}
	}
	return fmt.Sprintf("%d critical, %d warning, %d info, %d needs-validation across %d file(s); %d discarded (bad evidence), %d rejected by verifier, %d suppressed by learnings",
		crit, warn, info, needs, res.FilesReviewed, res.Discarded, res.Rejected, res.Suppressed)
}

// ExitCode maps a result to the CLI exit code under a fail
// threshold. A failed required pre-merge check also exits 1 —
// checks are gates, independent of the findings threshold.
func ExitCode(res Result, threshold Severity) int {
	if RequiredCheckFailed(res.Checks) {
		return 1
	}
	if threshold == "" {
		return 0
	}
	for _, f := range res.Findings {
		if f.State == StateConfirmed && f.Severity.Rank() >= threshold.Rank() {
			return 1
		}
	}
	return 0
}
