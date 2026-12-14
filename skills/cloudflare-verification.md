# Skill: adversarial verification (adapted from Cloudflare)

Sources: Cloudflare's `security-audit-skill` (MIT) and
`code-review` skill, plus the patterns from Cloudflare's internal
AI code review system (coordinator + specialist sub-reviewers,
judge pass, risk tiering).

## Core idea

Never trust the model that found the bug. Every candidate finding
is handed to a verifier whose only job is to **disprove** it
against the actual code. Only findings that survive get filed.

## How LocalCI applies it

- **Structured findings contract** (Cloudflare code-review skill):
  the reviewer returns structured findings only — file, exact line,
  severity, confidence, evidence snippet — no prose, no narration.
- **Three verdicts** (security-audit skill):
  - `confirmed` — real and evidenced in the code shown.
  - `needs_validation` — plausible but undecidable from the code
    shown; the missing fact must be named.
  - `rejected` — wrong, already handled, or not evidenced.
- **Discovery/validation split:** when a frontier model is
  configured it verifies findings made by the local model, so the
  two double-check each other.
- **Small-model hardening:** at the small tier, high-severity
  findings must survive verification twice (self-consistency).
- **Judge pass** (coordinator pattern): dedupe by
  file+line+category, drop below-threshold confidence, apply the
  small-model severity cap, honour learnings.
- **Risk tiering:** Trivial (≤10 added lines **and** ≤20 files) /
  Lite (≤100 added lines **and** ≤20 files) / Full (larger, more
  than 20 files, or any sensitive path — a sensitive path forces
  Full regardless of size). Migrations are never skipped by
  built-in file selection, but a config `exclude` still applies
  to them.
- **Coverage discipline:** the terminal summary reports severity
  counts (critical / warning / info / needs-validation) across
  the files reviewed, plus discarded (bad evidence), rejected
  (verifier) and suppressed (learnings) totals; `--json` carries
  the same counts as structured fields
  (`discarded_bad_evidence`, `rejected_by_verifier`,
  `suppressed_by_learnings`, `files_reviewed`, `files_skipped`
  with reasons) — a deterministic record of what was examined,
  in the spirit of Cloudflare's coverage ledger.

## Verifier prompt contract

The verifier receives the claim, the cited evidence, and numbered
code around the cited line. It must answer with one JSON verdict.
Unrecognised verdicts degrade to `needs_validation` — never to
`confirmed`.
