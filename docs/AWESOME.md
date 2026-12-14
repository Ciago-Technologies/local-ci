# Submitting LocalCI to awesome lists

Phase 7 left this open. Use this copy when submitting — follow each
list's own contribution rules (alphabetical order, format, one-line
description).

## One-line description

LocalCI — find out locally why CI will fail, before you push. A
local-first CI debugger: capture an environment fingerprint locally
and in CI, diff them, and get a fix — without running the whole
pipeline locally.

## Links

- Repo: https://github.com/Ciago-Technologies/local-ci
- Marketplace: listing published at v0.4.1 but not currently
  reachable (checked 2026-12-02) — link the repo instead until
  it is restored
- License: Apache-2.0 / MIT

## Lists to try (in order)

1. awesome-go — DevOps / CI section (Go binary, `go install`able).
   Not yet eligible: requires ≥5 months history (repo created
   2026-11-24, eligible ~2027-04), SemVer release, pkg.go.dev docs,
   ≥80% coverage.
2. awesome-github-actions — submitted 2026-11-24 as PR #1055
   (sdras/awesome-actions, Utility section). Awaiting maintainer;
   the PR is publicly invisible while the author account is flagged.
3. awesome-cicd (brandonhimpfen/awesome-cicd) — submission prepared
   2026-12-02, ready to open. Contributing rules checked: fork,
   branch, PR; format `- [Name](url) – description.`; no duplicates;
   early-stage projects may be declined at maintainer discretion.

## Ready-to-submit: awesome-cicd

Section: **Build & Test Automation**. Entry line:

```markdown
- [LocalCI](https://github.com/Ciago-Technologies/local-ci) – Find out locally why CI will fail before you push: fingerprint local and CI environments, diff them, and get a fix without running the whole pipeline locally.
```

PR title: `Add LocalCI to Build & Test Automation`

PR body:

```markdown
LocalCI is an open-source, local-first CI debugger. It captures an
environment fingerprint locally and in CI (runtime versions, OS/arch,
timezone/locale, env var names only, lockfile hashes), diffs them,
and suggests the fix — so developers find out locally why CI will
fail, before pushing, without running the whole pipeline locally.

- Repo: https://github.com/Ciago-Technologies/local-ci
- License: Apache-2.0 / MIT
- Ships as a single Go binary, a GitHub Action, and GitLab CI support.
```

Submission status: prepared, not yet opened — opening it needs a
working GitHub identity (the maintainer account is currently
flagged). Submit as soon as that clears.

## Checklist for the submitter

- [ ] Check the list's CONTRIBUTING.md for format and ordering
- [ ] Add LocalCI in alphabetical order, with the one-line description above
- [ ] Link the PR in the good-first-issue for this task
