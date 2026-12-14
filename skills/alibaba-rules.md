# Skill: deterministic rule pack (adapted from Alibaba OpenCodeReview)

Source: Alibaba OpenCodeReview (`alibaba/open-code-review`,
Apache-2.0) — "deterministic engineering × agent hybrid": let
deterministic code handle what must not fail (file selection,
bundling, rule matching, line coordinates) and let the model handle
semantic reasoning. Upstream claims (Alibaba's, not independently
verified by us): battle-tested inside Alibaba for two years;
precision-first with deliberately lower recall (best-config recall
~20% on its AACR-Bench). We adopt the precision discipline and the
rule classes, and measure recall ourselves with the eval harness —
our own precision/recall numbers come from `--eval`, not from
upstream marketing.

## What LocalCI adopts

- **Deterministic file selection/bundling** before any model call:
  skip binaries, generated files, lockfiles, vendored code;
  database migrations are never skipped by built-in selection
  (a config `exclude` still applies).
- **Rule classes** implemented in `internal/review/rules.go`:
  - `secrets/hardcoded-secret` — literal credentials in expanded
    formats: AWS keys, `sk-`/`sk-ant-` API keys, Slack tokens,
    private-key headers, credential assignments (placeholders
    excluded; detected values are redacted in all output).
  - `removal/security-relevant-removed` — removed lines that
    carried auth checks, validation/escaping, error handling or
    cleanup defers (removal review: deletions can remove
    protection, not just add bugs).
  - `sql-injection/string-built-query` — SQL built by
    concatenation/Sprintf/template/f-string; fix is parameterised
    queries.
  - `xss/unescaped-html` — innerHTML, document.write,
    dangerouslySetInnerHTML, template.HTML, mark_safe.
  - `nil-deref/unsafe-type-assertion` — Go type assertion without
    the comma-ok form (panics on mismatch).
  - `nil-deref/map-index-deref` — pointer from a map lookup
    dereferenced without an ok check.
  - `error-handling/ignored-error` — `_ = call()`, bare calls to
    known error-returning functions (Close, Remove, WriteFile...).
  - `error-handling/empty-catch` — empty catch / bare except.
  - `race/shared-mutable-state` — package-level map mutated with
    no synchronisation anywhere in the file.
- **Line-coordinate discipline:** deterministic code owns line
  numbers; model findings whose cited line/snippet don't match the
  file are discarded (fixes line-number drift, a known agent
  failure mode).

## Extending the pack

Add a rule: give it an ID (`area/name`), a category, a severity,
and a test fixture in `internal/review/testdata/eval`. A rule
without a fixture doesn't ship — precision is measured, not hoped.
