# Review practices — living record

Industry practices LocalCI Review follows. Rule: every practice
lands as a rule, a prompt change, or an eval case — never as
folklore. Add entries with source and date.

## Deterministic-first (Google Tricorder pattern)

Static analysis and linters run before any model call; their
findings are ground truth and are never second-guessed by the
model. Rationale: deterministic tools don't hallucinate, and
precision is what keeps developers trusting automated review.
Implemented: `internal/review/rules.go`, `linters.go`.

## Evidence-required findings (Alibaba OpenCodeReview)

Deterministic code owns file selection, bundling and line
coordinates; the agent does semantic analysis only. Model findings
must cite a line and quote code; mismatches are discarded.
Implemented: `ValidateEvidence` in `pipeline.go`.

## Adversarial verification (Cloudflare security-audit skill)

A fresh verifier tries to disprove each finding; discovery and
validation use different models where possible. Verdicts:
confirmed / needs_validation (missing fact named) / rejected.
Implemented: `Verify` in `provider.go`, pipeline stage 4.

## Risk tiering (Cloudflare internal AI review)

Classify the change before spending model effort: Trivial
(≤10 added lines, ≤20 files) / Lite (≤100 added lines, ≤20
files) / Full (larger, more files, or any sensitive path).
Database migrations are never skipped by built-in file
selection and count as sensitive paths, but an explicit config
`exclude` still applies to them. Implemented: `RiskTierFor`,
`SensitivePath` in `diff.go`.

## Judge pass (Cloudflare coordinator pattern)

After specialists report, one pass dedupes, drops false
positives and applies thresholds before anything reaches the
developer. Model-emitted category spellings are normalised to
canonical categories through an alias table (`NormalizeCategory`
— e.g. `style`/`formatting` map to `other`); the judge does not
re-categorise findings on merit. Implemented: `Judge` in
`pipeline.go`.

## Precision-first calibration (Alibaba AACR-Bench lesson)

Alibaba's benchmark (50 repos, 200 real PRs, 1,505 annotated
issues) shows precision-first systems earn trust even at lower
recall; one independent run of their tool disputed its precision,
which is why we measure our own numbers. Implemented: eval harness
(`--eval`) with per-case precision/recall; acceptance rate tracked
via learnings dismissals.

## Learnings as versioned calibration (vs CodeRabbit cloud learnings)

Dismissed patterns are stored in `.localci/learnings.yaml`,
committed with the repo: the whole team shares one calibration,
and it works identically locally and on the PR.

## Small-model honesty (LocalCI)

Publish expected review depth per model tier in the README; cap
small-model severity; require double verification for
high-severity small-model findings; flag high-risk paths as
"deep review recommended" instead of pretending depth.
Implemented: tier rules in `pipeline.go`, table in
`docs/REVIEW.md`.

## Repo context, retrieved deterministically (Phase 2, 2026-12-03)

The model reviews the diff plus retrieved repository context —
definitions, callers, tests, similar code — but retrieval itself
is deterministic engineering (Alibaba OCR pattern applied to
context): a local symbol/reference index, BM25 ranking, a hard
token budget, and priority-ordered assembly. Embeddings, when
configured, blend with lexical scores 50/50 rather than replacing
them, so retrieval stays explainable and works offline.
Cross-file breakage that can be decided mechanically (signature
changes with stale callers, removed symbols still referenced) is
a deterministic rule, not a model judgement. Context citations
extend the evidence rule: a finding may cite a context file only
when that file was sent as context, and its evidence is checked
against the indexed content. Implemented: `index.go`,
`retrieve.go`, `crossfile.go`, `embeddings.go`; eval fixtures
`go-crossfile-signature`, `go-removed-symbol`, `go-context-bug`.

## Guards must be sabotage-provable (LocalCI, 2026-12-09)

Every precision guard in the cross-file and evidence layers
ships with a test pair that turns red when the guard is removed
in a scratch copy: the ambiguity guard (same-name methods),
the cfg-duplicate skip, trait collapsing, the
missing-test-update signature-delta gate, verbatim multi-line
evidence matching, the cross-line fix-carry rule, and the Rust
literal stripper. A guard whose removal changes no test result
is decoration and gets replaced or removed. The Rust extractor
is additionally fuzzed against a second codebase (the rust
standard library subset: 4,325 files, 95,851 symbols, zero
invalid spans after fixes) so extractor bugs surface as
measurements, not anecdotes. Implemented:
`v0150_test.go`, sabotage proofs recorded with the v0.15.0
ship report.

## Practices to evaluate next

- Fix verification by compiling/running affected tests in a
  container before presenting a fix as one-click (Phase 3).
- Per-language precision tracking in the eval harness so weak
  languages are visible, not hidden in the aggregate.
- Measured precision delta of context retrieval on a real-PR
  golden set (fixture numbers prove pipeline behaviour only).
