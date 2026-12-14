// Package review implements LocalCI Review: a local-first auto code
// reviewer. It reviews a git diff before the push (or a PR/MR in CI),
// combining a deterministic layer (project linters + a built-in rule
// pack) with an OpenAI-compatible model layer, an evidence check, an
// adversarial verification pass, and a judge pass that applies
// thresholds and learnings.
//
// Precision comes first: a finding that reaches the user should
// almost always be real. Deterministic findings are ground truth;
// model findings must cite evidence that matches the code and
// survive a verifier whose job is to disprove them.
package review

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Severity levels, ordered critical > warning > info.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityWarning  Severity = "warning"
	SeverityInfo     Severity = "info"
)

// Rank returns a sortable rank (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}

// ParseSeverity validates a severity string.
func ParseSeverity(s string) (Severity, error) {
	switch Severity(strings.ToLower(strings.TrimSpace(s))) {
	case SeverityCritical, SeverityWarning, SeverityInfo:
		return Severity(strings.ToLower(strings.TrimSpace(s))), nil
	}
	return "", fmt.Errorf("unknown severity %q (want critical, warning or info)", s)
}

// Finding states after the accuracy pipeline.
const (
	StateConfirmed       = "confirmed"
	StateNeedsValidation = "needs_validation"
	StateRejected        = "rejected"
)

// Finding is one review result.
type Finding struct {
	ID          string   `json:"id"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	EndLine     int      `json:"end_line,omitempty"`
	Severity    Severity `json:"severity"`
	Confidence  float64  `json:"confidence"`
	Category    string   `json:"category"`
	Title       string   `json:"title"`
	Evidence    string   `json:"evidence"`
	Suggestion  string   `json:"suggestion,omitempty"`
	Source      string   `json:"source"` // "rule:<id>", "linter:<name>" or "model"
	State       string   `json:"state"`
	MissingFact string   `json:"missing_fact,omitempty"`
	// ContextOnly marks findings anchored outside the diff (e.g. a
	// stale caller in a context file). They are shown in reports
	// and the PR walkthrough, but cannot be posted as inline PR
	// comments because their line is not part of the diff.
	ContextOnly bool `json:"context_only,omitempty"`
	// SuggestionReady marks a suggestion that passed the evidence
	// guard against current file content, so it may be posted as
	// a one-click suggestion block (Phase 3).
	SuggestionReady bool `json:"suggestion_ready,omitempty"`
	// FixVerified is set when fix verification (parse/build +
	// affected tests) passed for the suggestion.
	FixVerified bool `json:"fix_verified,omitempty"`
	// FixNote explains the fix-verification outcome, e.g.
	// "fix verified (build+tests)" or "fix unverified: go vet failed".
	FixNote string `json:"fix_note,omitempty"`
	// Symbol is the enclosing symbol (function/method) name when
	// known. It is part of the stable finding ID so an issue
	// keeps its ID when unrelated edits shift its line number.
	Symbol string `json:"symbol,omitempty"`
}

// ComputeID sets the stable finding ID: a hash of file, category,
// normalised evidence and the enclosing symbol name when known.
// The line number is deliberately NOT part of the hash: the same
// issue re-found after unrelated edits shifted its line must keep
// its ID, which is what learnings, dismissals and PR dedupe key
// on. (Pre-Batch-B IDs hashed the line; PR posting fuzzy-matches
// prior posted findings by file+category+evidence so the upgrade
// does not re-post them.)
func (f *Finding) ComputeID() {
	h := sha256.Sum256([]byte(strings.Join([]string{
		f.File, f.Category, normalizeCode(f.Evidence), f.Symbol,
	}, "|")))
	f.ID = hex.EncodeToString(h[:])[:12]
}

// EvidenceHash returns a short hash of the finding's normalised
// evidence, used as the primary learnings suppression key.
func (f Finding) EvidenceHash() string {
	h := sha256.Sum256([]byte(normalizeCode(f.Evidence)))
	return hex.EncodeToString(h[:])[:16]
}

// normalizeCode collapses whitespace for evidence matching.
func normalizeCode(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// AddedLine is one added line in a diff, with its new-file line number.
type AddedLine struct {
	Line int
	Text string
}

// RemovedLine is one removed line in a diff. Line is the
// old-file line number; NewLineHint is the new-file line the
// removal sits before (the insertion point), used to anchor
// removal findings and chunks in the new file.
type RemovedLine struct {
	Line        int
	Text        string
	NewLineHint int
}

// FileDiff is one changed file in a change set.
type FileDiff struct {
	Path         string
	AddedLines   []AddedLine
	RemovedLines []RemovedLine
	Removed      int    // count of removed lines (pure-removal changes still review)
	Content      string // new file content, when readable
	IsNew        bool
	// Untracked marks a brand-new file pulled into a
	// working-tree review before `git add` (v0.16.1).
	Untracked bool
	Deleted   bool
	Binary    bool // binary file change (never counted as deleted)
}

// AddedSet returns the set of added line numbers for quick lookup.
func (fd *FileDiff) AddedSet() map[int]bool {
	set := make(map[int]bool, len(fd.AddedLines))
	for _, al := range fd.AddedLines {
		set[al.Line] = true
	}
	return set
}

// LineText returns the content of a 1-based line, or "". When
// the full file content is unavailable (diff without a checkout)
// the added-line text from the diff itself is used, so evidence
// can still be checked against the real added line.
func (fd *FileDiff) LineText(line int) string {
	if line < 1 {
		return ""
	}
	if fd.Content != "" {
		lines := strings.Split(fd.Content, "\n")
		if line <= len(lines) {
			return lines[line-1]
		}
		return ""
	}
	for _, al := range fd.AddedLines {
		if al.Line == line {
			return al.Text
		}
	}
	return ""
}

// TotalLines returns the new file's line count when content is
// available, else the highest added-line number (0 when unknown).
func (fd *FileDiff) TotalLines() int {
	if fd.Content != "" {
		return strings.Count(fd.Content, "\n") + 1
	}
	max := 0
	for _, al := range fd.AddedLines {
		if al.Line > max {
			max = al.Line
		}
	}
	return max
}

// RiskTier classifies a change set (Cloudflare pattern).
type RiskTier string

const (
	TierTrivial RiskTier = "trivial"
	TierLite    RiskTier = "lite"
	TierFull    RiskTier = "full"
)

// ChangeSet is a parsed, filtered diff ready for review.
type ChangeSet struct {
	Files      []FileDiff
	Tier       RiskTier
	TotalAdded int
	Skipped    []string // files skipped by deterministic selection, with reason
	HeadSHA    string
	BaseSHA    string
	// DeletedFiles lists files deleted by the change (excluded
	// from Files, but cross-file rules still check their removed
	// symbols against the repo).
	DeletedFiles []string
	// BinaryFiles lists binary files in the change (excluded
	// from review; surfaced by the binary pre-merge check).
	BinaryFiles []string
	// UntrackedFiles lists untracked new files pulled into a
	// working-tree review (v0.16.1): brand-new files are review
	// subjects before `git add`, and the report surfaces them.
	UntrackedFiles []string
	// ParseError records a malformed-diff rejection (e.g. a hunk
	// header with an out-of-range start). The change set is then
	// empty rather than built on untrusted line numbers.
	ParseError string
}

// FileSummary is one file's entry in the change summary
// (walkthrough + terminal header, Phase 3).
type FileSummary struct {
	Path    string `json:"path"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	// Untracked marks a brand-new file reviewed before
	// `git add` (additive in findings schema 1.0).
	Untracked bool     `json:"untracked,omitempty"`
	Symbols   []string `json:"symbols,omitempty"` // changed symbol keys
	Findings  int      `json:"findings"`
	Risk      string   `json:"risk,omitempty"` // "high" for sensitive paths / critical findings
	Summary   string   `json:"summary"`        // one line: model-written or deterministic fallback
}

// Check statuses for pre-merge checks.
const (
	CheckPass = "pass"
	CheckFail = "fail"
	CheckSkip = "skip"
)

// CheckResult is one pre-merge check outcome (Phase 3).
type CheckResult struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // pass | fail | skip
	Detail   string `json:"detail,omitempty"`
	Required bool   `json:"required,omitempty"` // failure gates the review state
}

// PRMeta carries PR/MR metadata for pre-merge checks and command
// authorisation. Empty in local mode.
type PRMeta struct {
	Title  string `json:"title,omitempty"`
	Body   string `json:"body,omitempty"`
	Author string `json:"author,omitempty"`
}

// Result is the outcome of a review run.
// FindingsSchemaVersion is the version of the findings JSON
// contract emitted by FormatJSON and SaveLastReview (published
// schema: docs/findings-schema-1.0.json). Consumers pin this
// version; the field is additive — output without it is the
// pre-1.0 shape with identical field meanings.
const FindingsSchemaVersion = "1.0"

type Result struct {
	// SchemaVersion is the findings contract version. It is
	// stamped at the JSON render boundaries (FormatJSON,
	// SaveLastReview); in-memory results leave it empty.
	SchemaVersion  string    `json:"schema_version,omitempty"`
	Findings       []Finding `json:"findings"`
	Suppressed     int       `json:"suppressed_by_learnings"`
	Discarded      int       `json:"discarded_bad_evidence"`
	Rejected       int       `json:"rejected_by_verifier"`
	Tier           RiskTier  `json:"tier"`
	FilesReviewed  int       `json:"files_reviewed"`
	FilesSkipped   []string  `json:"files_skipped,omitempty"`
	Summary        string    `json:"summary,omitempty"`
	EscalationHint []string  `json:"escalation_hint,omitempty"`
	HeadSHA        string    `json:"head_sha,omitempty"`
	// ContextUsed reports whether repo context from the local index
	// was retrieved for this run; ContextSnippets counts snippets
	// sent across all chunks.
	ContextUsed     bool `json:"context_used,omitempty"`
	ContextSnippets int  `json:"context_snippets,omitempty"`
	// Phase 3 walkthrough data: per-file change summary, the
	// Mermaid change diagram ("" when skipped), the review-effort
	// estimate in minutes, files needing attention, pre-merge
	// check results, and the decided PR review state.
	ChangeSummary []FileSummary `json:"change_summary,omitempty"`
	Diagram       string        `json:"diagram,omitempty"`
	EffortMinutes int           `json:"effort_minutes,omitempty"`
	Attention     []string      `json:"attention,omitempty"`
	Checks        []CheckResult `json:"checks,omitempty"`
	ReviewState   string        `json:"review_state,omitempty"` // COMMENT | REQUEST_CHANGES | APPROVE
	TotalAdded    int           `json:"total_added,omitempty"`
	TotalRemoved  int           `json:"total_removed,omitempty"`
	// ResolvedFindings lists findings posted on earlier PR runs
	// that no longer reproduce on the full PR diff (PR mode;
	// filled by the poster, shown as resolved in the walkthrough).
	ResolvedFindings []Finding `json:"resolved_findings,omitempty"`
	// SkippedLongLines counts added lines over the 64KB regex
	// cap that deterministic regex rules skipped.
	SkippedLongLines int `json:"skipped_long_lines,omitempty"`
	// ModelUnavailable is set when every model chunk failed and
	// the result is deterministic-only.
	ModelUnavailable bool `json:"model_unavailable,omitempty"`
}
