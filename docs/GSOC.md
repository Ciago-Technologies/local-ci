# Google Summer of Code — LocalCI

LocalCI is preparing a GSoC organisation application (target:
January 2029, when the project will be ~1.5 years old with users,
contributors and proof). This page is the living ideas list and
proof log; it is updated monthly.

## Project ideas (draft)

### Small (~90h)
1. **New deterministic rule pack** — e.g. Dockerfile/compose
   hardening rules with seeded fixtures and precision tests.
2. **Language index: Java/Kotlin symbols** — regex-level symbol
   extraction + BM25, following the existing Go/TS/Python/Rust
   pattern.
3. **SARIF/report polish** — richer SARIF properties, GitHub
   code-scanning round-trip tests.

### Medium (~175h)
4. **Linter breadth** — Semgrep/OpenGrep + actionlint + hadolint
   integration behind the evidence-required findings pipeline.
5. **IDE extension (VS Code)** — inline review findings from the
   local binary, offline, no account.
6. **Affected-test selection** — index-based opt-in job mode
   (Repo A half of platform Phase 4).

### Large (~350h)
7. **Type-aware symbol resolution** — go/types-backed cross-file
   analysis replacing name-based resolution, with precision
   benchmark vs current engine.
8. **AACR-Bench model-layer evaluation harness** — reproducible
   precision/recall measurement for the review model layer.

## Mentors
- Anuj Kumar Tiwari (Ciago Technologies) — primary
- Platform (Repo B) maintainer — co-mentor
- Backup mentor: to be named before application

## Proof log (monthly)
| Month | Release | Users/partners | Contributors | Notes |
|---|---|---|---|---|
| 2026-12 | v0.16.1 | 18 design-partner teams contacted, replies pending | core team | GitHub release + topics fixed; CoC/AI policy/issue templates added |
| 2027-01 | v0.17.3 (28 Dec 2026, GitHub + GitLab) | 18 design-partner teams contacted, 0 replies, 0 onboarded | core team only; no outside contributors merged | GitHub 0 stars / 0 forks / 8 open issues; GitLab 0 stars / 0 forks; SonarQube first scan 30 Dec: 0 bugs/vulns/hotspots, 76.2% coverage |
