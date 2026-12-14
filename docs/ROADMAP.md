# LocalCI Roadmap

Vision: **Find out locally why CI will fail — before you push.**

## Phase 0 — Repo setup (done)

- [x] Repo in `Ciago-Technologies/local-ci`, public, dual Apache-2.0 / MIT
- [x] README with vision and scope
- [x] Go module, CLI skeleton (`--help`, `--version`, stub `capture` / `diff`)
- [x] `internal/fingerprint` types — env names only, never values
- [x] CI workflow: build + vet + test on push

Exit criteria: repo is live, `go build ./...` passes in CI, scope is locked.

## Phase 1 — MVP `capture` + `diff` (done 2026-11-24)

- [x] `localci capture` writes a JSON fingerprint to stdout / file (`-o`, `--dir`)
- [x] Collect: Go / Node / Python versions, OS + arch, timezone, locale, CPU / memory, env names, lockfile hashes, git commit, case-sensitivity
- [x] `localci diff a.json b.json` prints a human-readable diff, exit 1 on differences, 0 on match
- [x] `--json` output for scripting; hardware differences marked `severity: info`
- [x] Tests: 6 passing, incl. fixtures for a known mismatch (Node 20.11 vs 20.9, Asia/Kolkata vs UTC, missing STRIPE_KEY, lockfile drift) and a no-secrets test
- [ ] Tested on macOS (Linux verified; macOS still to do)

Exit criteria: a real "passes locally, fails in CI" case is diagnosed in under a minute with a copy-pasteable diff.

## Phase 2 — GitHub Action (done 2026-11-24)

- [x] `Ciago-Technologies/local-ci` action (`action.yml`, composite): build from source, `capture` in CI, upload fingerprints as artifacts
- [x] Compare in PR: post the diff as a comment, fail the check with the diff (`fail-on-diff`, `comment-on-pr` inputs)
- [x] Baseline is a committed `.localci/local.json`; missing baseline warns and passes instead of failing the first PR
- [x] Docs: one workflow snippet a user can copy in 2 minutes (`examples/pr-check.yml`, `docs/ACTION.md`)
- [x] Tested locally with `scripts/simulate-action.sh`: match / mismatch / missing-baseline scenarios

Exit criteria: a user can copy one workflow file and get a LocalCI check on their next PR.

## Phase 3 — Workflow-aware diff + fixes (done 2026-11-24)

Revised after a gap review (2026-11-24): Phase 1–2 showed a diff, but
didn't say why CI would fail, and flagged harmless mismatches (timezone,
CPU) the same way as a missing secret. Phase 3 fixes that:

- [x] `internal/workflow`: parse `.github/workflows/*.yml` — runtimes
      (`setup-node` / `setup-go` / `setup-python` / ...), `runs-on`,
      `strategy.matrix`, `services`, and env var names from job/step env
- [x] `localci diff --workflows DIR`: only show mismatches in things a
      job actually uses; hide the rest (`--show-unused` to see them).
      Fail-open: unparsable workflows or no workflows = show everything.
- [x] Severity ranking: `critical` (missing env/runtime, major version
      change, lockfile drift), `warning` (minor version drift, timezone,
      locale, OS), `info` (CPU/memory)
- [x] Each diff line gets a suggested fix (`Fix` field in JSON, `Fix:`
      line in human output)
- [x] `localci capture --include-values NODE_ENV,TZ`: opt-in values for
      explicitly named, safe vars only — a wrong value is a critical diff
- [x] Release binary: `.goreleaser.yml` + `examples/release.yml` (copy
      to `.github/workflows/release.yml` manually; tag `v*` to publish)
- [x] Action: new `workflows-dir` input (default `.github/workflows`),
      passed to `diff`; docs updated
- [x] Tests: 10+ passing (workflow parser, workflow filtering,
      severity, fixes, env-value opt-in); demo: 7 fixture diffs → 3
      shown, 4 hidden with `--workflows`

Exit criteria: a diff now reads as "this job will fail because X",
with a fix — not "here are 7 differences, good luck".

## Phase 4 — Matrix + baseline freshness (done 2026-11-24)

- [x] Multiple baselines: `localci diff --baseline-dir .localci ci.json`
      picks the baseline matching the CI fingerprint (OS, arch,
      runtime major versions) — one baseline per matrix cell
      (`.localci/ubuntu-node20.json`, `.localci/macos-node22.json`)
- [x] Runner image fingerprinted: `runner_image` from the
      `ImageOS` / `ImageVersion` env vars on GitHub-hosted runners;
      a change is a warning diff with a fix (pin `runs-on`)
- [x] Baseline staleness: `diff` warns when the baseline is older
      than 30 days (`BaselineMaxAgeDays`); a stale baseline is a
      warning, not a difference
- [x] Action: new `baseline-dir` input; matrix example in
      `examples/pr-check-matrix.yml`; `branding` added for the
      GitHub Marketplace listing
- [x] Tests: 17 passing (baseline pick, no-match error, staleness,
      runner image); demo: correct cell picked, 40-day-old baseline
      warns, runner image change shows as a warning diff
- [x] Published to the GitHub Marketplace as release v0.4.1. (v0.4.0
      was published as a plain release first; Marketplace publishing
      failed because the action name "LocalCI" was not unique, so the
      action was renamed to "Ciago LocalCI" and released as v0.4.1.)

Exit criteria: a matrix build (Ubuntu + macOS, Node 20 + 22) compares
each cell against its own baseline, and a stale baseline or a new
runner image is flagged instead of silently passing.

## Phase 5 — Fingerprint coverage (done 2026-11-24)

- [x] Runtimes: Rust (`rustc`), Java, Ruby, .NET added to `capture`
      (Go / Node / Python were already there); the workflow parser
      already knew their `setup-*` actions
- [x] OS release: `os_release` from `/etc/os-release` (`ubuntu 24.04`)
      or `sw_vers` on macOS — distinguishes 22.04 from 24.04
- [x] Services: `services` map from the workflow's `services:` block
      (name -> image, e.g. postgres -> `postgres:16`); Dockerfile
      base image from the first `FROM` line
- [x] Lockfile detail: `lockfile_packages` parsed for 9 formats
      (package-lock.json incl. legacy layout, yarn.lock,
      pnpm-lock.yaml, Cargo.lock, poetry.lock, Gemfile.lock,
      composer.lock, go.sum, Pipfile.lock); the diff now names the
      packages — "react 18.2.0 → 18.3.0, axios added, moment removed"
- [x] Repo facts via `git ls-files`: line endings (lf / crlf /
      mixed, sampled from tracked text files), executable file count,
      symlink count
- [x] Diff + fixes + workflow-aware filtering for all new fields;
      full system-package inventory deliberately NOT done (too big,
      too noisy — OS release + runner image cover the common cases)
- [x] Tests: 34 passing (lockfile parsers for all 9 formats,
      runtimes via stub binaries, services, git facts, lockfile
      detail diff); demo: lockfile detail names the 3 changed
      packages, git facts capture mixed endings + exec + symlink

Exit criteria: a lockfile change now reads as "react went
18.2.0 → 18.3.0", not "hash changed" — and a repo that only
works on one OS / runtime is fingerprinted, not guessed.

## Phase 6 — Run the failing step locally (done, v0.6.0-phase6)

- `localci run -- <command>` runs one command in a Docker container
  matching the CI image; repo mounted at `/work`, exit code passed through
- `localci run --workflow FILE --job JOB --step NAME` runs one workflow
  step's `run:` script in the container matching that job's runs-on
- Image selection: `--image` flag, CI fingerprint runner image
  (ubuntu24 → ubuntu:24.04), Dockerfile FROM, runs-on label, default ubuntu:24.04
- `uses:` steps refused; `${{ ... }}` env values skipped with a warning;
  job services warned about, not started; `--env NAME[=VALUE]` opt-in only,
  values never printed (masked in --dry-run)
- Docker required at run time; `--dry-run` shows the exact docker command
- Deliberately not a full `act` clone: one command, one container, no services

Exit criteria: a failing `npm test` step can be reproduced locally in
the matching container with one command — and a machine without Docker
gets a clear error, not a silent failure.

## Phase 7 — Launch (done, v0.7.0)

- Dogfood the Action on real repos: `examples/dogfood.yml` — copy to
  `.github/workflows/localci.yml` via the web UI to run LocalCI on
  itself. (Workflow files can't be pushed by the GitHub App.)
- GitLab support: `examples/gitlab-ci.yml` + [GITLAB.md](GITLAB.md) —
  capture + diff run as plain CI YAML; no MR comment yet (see issue
  draft in GOOD_FIRST_ISSUES.md).
- Demo: `scripts/demo.sh` (the 30-second aha moment, runnable, no
  Docker needed) + animated `docs/demo.gif` (generated by
  `scripts/make-demo-gif.py`) embedded in the README.
- README polish: CI + Marketplace + license badges, `go install`
  one-liner, demo GIF, links to RUN.md / GITLAB.md.
- Good-first-issues: [GOOD_FIRST_ISSUES.md](GOOD_FIRST_ISSUES.md) —
  4 ready-to-paste drafts (macOS verify, Bun runtime, `run --service`,
  SARIF output). The GitHub App can't create issues, so a maintainer
  files them from these drafts.
- Repo's own CI verified green: latest run (Phase 6, 11a8bb44)
  completed with conclusion `success` via the GitHub API.
- Still open: submitting to awesome lists.

## v0.7.1 — Dogfood fixes (done)

Dogfooding the Action on its own repo (PR #1, PR #2) exposed three
real defects, all fixed here:

- `gh pr comment` ran without `GH_TOKEN`, so the PR comment was
  never posted (the `|| echo` fallback swallowed the error). The
  Action now sets `GH_TOKEN: ${{ github.token }}` on the comment step.
- The diff was never printed to the job log — only to the artifact —
  while the fail message said "see the diff above". The diff step
  now cats `localci-diff.txt`.
- `git_commit` was compared, which would fail every PR on the
  commit alone (a baseline's commit always differs from the PR
  head). New `localci diff --ignore` flag; the Action passes
  `--ignore git_commit`. Tests: 44 passing, simulation 8/8.

## v0.7.2 — Dogfood fix, part 2 (done)

v0.7.1 fixed the token but the comment still didn't post: `gh pr
comment` failed with `GraphQL: Resource not accessible by
integration (addComment)`. Root cause was in our own repo, not the
Action: the dogfood workflow (`.github/workflows/localci.yml`,
copied from `examples/dogfood.yml`) declared no `permissions:`,
while the other examples did — so its token was read-only for pull
requests. Fixed by adding `permissions: contents: read,
pull-requests: write` to `examples/dogfood.yml` and documenting
that the calling workflow must declare it. Also made the comment
step's fallback emit a `::warning::` annotation instead of a plain
echo, so a failed comment is visible in the run UI rather than
silently swallowed.

## v0.7.3 — Dogfood fix, part 3 (done)

The verified PR #2 comment showed a second, real diff: the runner
image had drifted two days after the baseline was captured
(`ubuntu26/20261116.88.1` vs `...202.1`). GitHub updates runner
images roughly weekly, so showing `runner_image` would fail every
PR on image drift alone. The workflow filter now hides it (like
cpu/memory); the `os` field and runtime versions still catch
meaningful platform change, the staleness warning covers baseline
age, and standalone `localci diff` still shows it. Tests: 45
passing, simulation 9/9.

Exit criteria: someone who has never seen LocalCI can install it,
run the demo, and understand the point in 30 seconds — and the
repo's own CI is green.

## v0.7.4 — Cover the remaining gaps (done 2026-11-28)

Gap review on 2026-11-28 found Phases 3-7 already done on main
(v0.7.3), so this release covers what was still open in
GOOD_FIRST_ISSUES.md and the gap list:

- Bun runtime: `bun --version` captured, `oven-sh/setup-bun`
  parsed (setup + matrix + `bun test` heuristic), fix suggestions
  use the right action name. Deno added the same way
  (`denoland/setup-deno`).
- `localci run --service`: repeatable `--service postgres:16`
  (or `db=postgres:16`) starts services detached before the run,
  prints `docker rm -f localci-<name>` to stop them; `--dry-run`
  shows the service start commands. Default unchanged: no
  services unless asked.
- SARIF output: `localci diff --sarif -o out.sarif` writes
  SARIF 2.1.0, one result per difference, level error/warning/note
  by severity, rule id from the diff field, message = detail + fix.
- GitLab MR comment: `examples/gitlab-ci.yml` now posts the diff
  as an MR note via the GitLab API (`scripts/post-gitlab-mr.py`,
  `CI_JOB_TOKEN`); best-effort — the diff stays in the job log
  and the job still fails on differences if posting fails.
  (Superseded in v0.7.5: `CI_JOB_TOKEN` gets HTTP 401 from the
  notes endpoint; a `LOCALCI_GITLAB_TOKEN` project token is
  required — see the v0.7.5 entry.)
- Tools inventory (scoped system-package gap): `capture` now
  records versions of git, docker, make, gcc and curl when present
  on PATH, diffed as `tool:<name>` with fixes. A full package
  inventory is still deliberately not done (too big, too noisy).
- macOS verify: `scripts/verify-macos.sh` — run on a real Mac,
  it builds, captures and checks os/memory/os_release. Still
  open: needs a Mac to run (this VM is Linux).
- Awesome lists: draft submission text in `docs/AWESOME.md`;
  still open: an actual PR to a list needs a maintainer.

Tests: 50+ passing (bun/deno, tools, SARIF, service dry-run +
fake-docker start-first, workflow bun parsing); `go vet` clean.

## v0.7.5 — First release with downloadable binaries (done 2026-12-02)

- Prebuilt binaries for Linux, macOS and Windows (amd64 + arm64)
  with sha256 checksums, published as a GitLab release
  (ciago-technologies-group/local-ci). Bitbucket mirror links to
  the same downloads (Bitbucket Downloads is not available on
  the Free plan). Provenance: v0.7.5 is a **GitLab-only
  release** — no GitHub tag or GitHub release was cut for it.
- Version constant bumped to 0.7.5 so tag, notes and `--version`
  agree. The GitHub Action stays @v0.7.4 until the next GitHub
  tag is cut.
- README Install section: download links + checksum verification.
- GitLab MR comment verified live: a real diff note posted to a
  throwaway MR (2026-12-02). Variant B (real MR pipeline, same day)
  proved the pipeline path and found three real bugs, all fixed:
  a YAML-breaking colon in the example's echo line, `go install`
  producing a `local-ci` binary (not `localci`), and `CI_JOB_TOKEN`
  receiving HTTP 401 from the MR notes endpoint — the comment now
  uses a `LOCALCI_GITLAB_TOKEN` project token (Bearer), proven
  end-to-end with a live 201 note post.
- Verification: 54 tests passing, `go vet` clean, `govulncheck`
  reports 0 vulnerabilities affecting the code.

## Review Phase 1 — auto code reviewer (done 2026-12-02, v0.8.0)

- `localci review`: deterministic layer (project linters +
  built-in rule pack adapted from Alibaba OpenCodeReview classes)
  then a model layer over any OpenAI-compatible endpoint
  (Ollama/BYOK), evidence validation, adversarial verification
  (Cloudflare pattern), judge pass with learnings.
- Modes: pre-push local (working tree / staged / base), post-PR
  inline comments + walkthrough with incremental re-review
  (GitHub reviews API, GitLab MR discussions), `--fix` with
  evidence-checked application, `--dismiss` learnings.
- Model tiers with honest depth table in README/docs; small-model
  rules (function-sized chunks, double verification, severity
  cap); routed tier escalates high-risk files to a frontier model.
- Eval harness (`--eval`) over golden fixtures reporting
  precision/recall/F1; review skills seeded in `skills/`
  (Alibaba rules, Cloudflare verification), practices recorded in
  `docs/REVIEW_PRACTICES.md`.
- Verification: 69 tests passing (54 existing + 15 review),
  `go vet` + gofmt clean, fixture eval precision/recall 1.00/1.00
  (seeded fixtures with a fake provider — not a real-world claim).
  No live-model test on the build VM (no Ollama/API key there);
  provider verified against a fake OpenAI-compatible server.
  `govulncheck` clean under Go 1.26.11 (stdlib CVEs in older Go
  are server-side net/http issues; build release binaries with
  Go ≥1.26.11).
- Version bumped to 0.8.0. Release/tag is a separate decision.

## v0.8.0 released (2026-12-02)

- GitLab release v0.8.0: six prebuilt archives (Linux/macOS/Windows
  × amd64/arm64) + checksums, built with Go 1.26.11
  (`govulncheck` clean); binaries report `localci 0.8.0`.
  Release: https://gitlab.com/ciago-technologies-group/local-ci/-/releases/v0.8.0
- The GitHub Action stays at `@v0.7.4` until the next GitHub tag;
  standalone binaries are v0.8.0 (stated openly in the README —
  no silent mismatch).
- Honest limits carried into the release notes: no live-model
  test yet (provider verified against a fake OpenAI-compatible
  server), fixture eval numbers are fixture-only, `--fix` not yet
  compile/test-verified in a container.

## Hermetic, fingerprinted CI execution (done 2026-12-02, v0.9.0)

- **Canonical fingerprint hash** (`fingerprint.Hash`): SHA-256 of
  canonical JSON; excludes captured_at, git_commit, cpu/memory,
  env values (never keyed on) and derived lockfile detail. Same
  environment = same hash across time, hardware, and commits.
- **Job cache** (`localci run --cache`): key = fingerprint hash +
  job + command + image + input hashes (lockfiles + workflow file
  by default, `--cache-inputs` globs to extend). Hits replay the
  stored outcome (exit code, log tail, artifacts) without
  running. `localci cache list` / `prune --older-than`.
- **Run history + flaky detection**: every run appends to
  `.localci/history.jsonl` with per-test results (`go test -json`
  auto-parsed, `--junit` for JUnit XML). `localci flaky` reports
  tests/jobs that passed and failed under the same fingerprint
  hash + commit; cached runs are not evidence.
- **Quarantine**: `localci flaky quarantine` writes
  `.localci/quarantine.yaml` (team-shared, committed);
  `run --quarantine` exits 0 only when every failing test is
  quarantined, and says which. Stable-passing entries are
  flagged as unquarantine candidates, never auto-removed.
- **Replay**: `localci replay --last-failed` re-runs a failed job
  in a container matching its recorded fingerprint (official
  runtime image at the recorded major.minor, TZ/locale applied,
  recorded services started), then prints the fingerprint diff.
  `--fingerprint ci.json --job JOB` replays against a CI capture.
- Verification: 88 tests passing (69 + 19 new), `go vet`/gofmt
  clean, `govulncheck` clean under Go 1.26.11. Smoke-tested
  end-to-end with a fake Docker: cache miss→hit (command ran
  once), flip-flopping test detected and quarantined,
  `--quarantine` run exits 0, replay dry-run picks the recorded
  runtime image. Honest limit: no real Docker on the build VM —
  the replay container path is verified via dry-run/fake-docker
  only; first live Docker replay is on the user's machine.
- Docs: `docs/HERMETIC.md` + README section. Version 0.9.0.

## Review rule fixes (done 2026-12-02, v0.9.1)

Two deterministic-rule gaps found by live-testing the published
v0.9.0 binary with `localci review --no-model` against a seeded
buggy file, fixed and covered by tests:

- **Ignored error, multi-return blanking**: `cfg, _ := os.ReadFile(...)`
  was not flagged (the rule only fired when the blank was the sole
  LHS). Now flagged when the last LHS is `_` and the call is a
  known error-returning selector (ReadFile, Create, Query, Scan,
  Close, …). Map/type-assertion/channel comma-ok forms stay
  unflagged (non-call RHS).
- **Map-index nil deref via field access**: `u := users[id]; u.Name`
  on a `map[string]*User` was not flagged (the rule required a
  star deref). The rule now collects pointer-valued maps declared
  in the file (params, vars, short decls) and flags field/method
  access on their elements without an ok check. Value-type maps
  and the comma-ok form stay unflagged.
- The `go-ignored-error` eval fixture now expects the
  `f, _ := os.Create(...)` finding it previously missed; a new
  `go-map-index-deref` fixture covers the second fix. Eval: 9/9
  fixtures precision/recall 1.00 (fixture numbers, fake provider).
- Verification: 90 tests passing (88 + 2 new), `go vet`/gofmt
  clean, `govulncheck` clean under Go 1.26.11. Final check with
  the published v0.9.1 binary on the seeded file: exactly 4
  findings (hardcoded secret, SQL injection, map-index nil deref,
  ignored ReadFile error), exit 1.
- Docs fix (2026-12-03): `examples/gitlab-ci.yml` now downloads
  the v0.9.1 release binary from the GitLab package registry
  instead of `go install …@latest`, which resolves via GitHub
  tags and currently fetches the older v0.7.4. Example steps call
  `localci` (release binary name); `docs/GITLAB.md` updated to
  match.

## Review Phase 2 — repo-wide review context (done 2026-12-03, v0.10.0)

The reviewer now sees the repo, not just the diff. A local index
(embedded in the binary, pure Go — EliteSand is still in its
development phase and deliberately not a dependency) powers
context retrieval and cross-file deterministic checks:

- **`localci index`** builds `.localci/index/` (versioned JSON):
  symbols (Go via `go/parser` with canonical type signatures;
  JS/TS/Python regex-level), references with a Go package/import
  name-resolution guard, imports, test associations, and a BM25
  document set. `git ls-files` honours `.gitignore`; binaries,
  generated files, vendored code and lockfiles are skipped.
  Refresh is incremental by content hash; `--status` reports
  counts and staleness; `review` auto-refreshes when stale.
- **Context retrieval per chunk**: definitions of used symbols,
  direct callers of changed functions, associated tests, top-k
  similar snippets, and recent commit subjects for the file —
  injected as a delimited Repository context section under a
  token budget (default 2000, halved for small models).
  Findings may cite context files; evidence is validated
  against the index and only for files actually sent as
  context. Context-anchored findings are walkthrough-only in
  PR mode (outside the diff, so not postable inline).
- **Cross-file rules** (deterministic layer, base versions from
  git): `cross-file/signature-change` (exported Go signature
  changed, callers not updated — variadic-append treated as
  compatible, rename-only changes ignored),
  `cross-file/removed-symbol` (removed/deleted exported symbol
  still referenced; moved symbols not flagged),
  `cross-file/missing-test-update` (info). Pure-removal changes
  (no added lines) now stay in the changeset so removals are
  reviewed.
- **Optional embeddings**: `embeddings_model` config /
  `LOCALCI_REVIEW_EMBEDDINGS_MODEL` enables `/embeddings`
  vectors stored per snippet (incremental, model-change safe);
  retrieval blends BM25 + cosine 50/50. Default is lexical-only.
  An embeddings failure degrades to lexical with a warning.
- **Verification**: 111 tests passing (90 + 21 new: extraction,
  incremental refresh, retrieval ranking/budget, embeddings via
  fake server, cross-file positive/negative cases, pipeline
  context-citation validation, HTTP context injection). Eval: 12/12 fixtures
  precision/recall 1.00 (fixture numbers, fake provider — no
  live-model test possible on the build VM). Index on this
  repo: 79 files, 658 symbols, 6,383 references, ~400 ms build,
  ~635 KB index.json. Smoke: synthetic signature change in a
  scratch repo fires `cross-file/signature-change` naming the
  stale caller, exit 1.
- **Honest limits**: name resolution is name-based plus the Go
  package/import guard, not full type checking (same-name
  symbols can conflate; interface-satisfaction changes are not
  detected). JS/TS/Python extraction is regex-level. Embeddings
  are verified against a fake server only.

## Review Phase 3 — CodeRabbit-parity polish (done 2026-12-03, v0.11.0)

- **Walkthrough upgrade**: per-file change summaries
  (model-written when a model is configured, deterministic
  fallback), a Mermaid change diagram generated from the symbol
  graph (changed symbols + in-diff callers/callees, 15-node cap
  with hub symbols winning the budget, skipped for trivial
  diffs), findings grouped by severity with file links and a
  fix column, files-needing-attention list, review-effort
  estimate. Terminal report opens with the same change summary.
- **One-click autofix**: evidence-checked suggestions posted as
  GitHub ```` ```suggestion ```` blocks (multi-line via
  `start_line`) and GitLab ```` ```suggestion:-N+0 ```` blocks
  anchored at the last replaced line. Needs-validation findings
  never carry one-click fixes.
- **Fix verification** (`--fix --verify`, or `verify_fixes:
  true` in PR mode): patch applied to a temp copy (git
  worktree), parse check (Go `go/parser`, Python compile),
  `go vet` for stdlib-only Go packages, affected tests run via
  the container machinery. Three-way outcome: verified /
  failed (suggestion removed, marked `fix unverified: <reason>`)
  / unavailable (no Docker — suggestion kept, marked
  unverified; infrastructure absence is not a fix failure).
  Cached in `.localci/fixcache/`.
- **Pre-merge checks** (`checks:` in review.yaml): title regex,
  description non-empty, changelog updated, no added
  TODO/FIXME, changed-export test coverage (reuses the
  missing-test-update signal), binary-files warning. Required
  failures exit 1 locally and request changes in PR mode;
  unavailable inputs skip, never guess.
- **Review states**: GitHub `REQUEST_CHANGES` on confirmed
  findings at/above `request_changes_on` (default critical) or
  required-check failure, with a 422 fallback to `COMMENT`
  (author cannot review own PR); `APPROVE` only under explicit
  `approve_when_clean: true` with zero confirmed findings and
  no failed checks. GitLab: banner + opt-in MR approve.
- **Review commands**: PR author only — `@localci review`
  (full re-review), `explain`, `fix`, `dismiss` (learning +
  GitLab thread resolution; GitHub resolution needs GraphQL
  and is not done). Processed once via walkthrough state;
  CI dismissals persist in state since CI cannot commit
  learnings back. Requires comment-event workflow triggers
  (documented in REVIEW.md).
- **Verification**: 124 tests passing (111 + 13 new: suggestion
  formatting both platforms, diagram bounds, walkthrough
  rendering, checks pass/fail/skip, review-state matrix, fix
  verification verified/downgrade/unavailable + cache,
  command parsing/idempotency, GitHub + GitLab command flows
  via fake servers). Eval: 13/13 fixtures, TP=14 FP=0 FN=0
  (fixture numbers, fake provider). govulncheck clean.
- **Honest limits**: fix verification's container test stage
  is fake-runner-verified on the build VM (no Docker there);
  the parse/vet stages run for real. No live-model test yet
  (Ollama run pending on Anuj's machine). Docstring generation
  and linked-issue context remain Phase 4.

## Release integrity (pipeline hardening, pre-v0.11.1)

- CI and example workflows SHA-pin third-party actions (with
  version comments) and build/test with the Go 1.26.11
  toolchain (the module requires Go 1.23+); CI runs
  `govulncheck` and `go test -race` under least-privilege
  permissions (`contents: read`).
- `.goreleaser.yml` now configures cosign keyless signing of
  the checksums file and per-archive SBOMs, and the release
  workflow grants `id-token: write` for it. Signing activates
  on the next GitHub release; until then the GitLab releases
  remain checksum-only (stated openly in the README install
  section — verify downloads against `checksums.txt`).

## v0.11.1 — pre-Phase-4 audit fixes (2026-12-03)

A six-pass audit (fingerprint/diff/run, review pipeline,
hermetic, security, robustness/fuzz, docs/claims) plus a
coverage pass found and fixed defects across every area.
Highlights:

- **Security**: PR-mode review configuration and learnings now
  load from the PR base ref only (a hostile PR can no longer
  redirect model traffic, name a CI token as the API key, or
  disable the gate); walkthrough state is accepted only from
  the token's own identity; hardcoded secrets are redacted at
  construction and every render boundary (terminal, JSON,
  PR comments, model prompts); cache pruning can no longer
  delete outside the cache directory; provider URLs are
  validated (https or loopback, dial-time private-IP block);
  subprocesses run with scrubbed environments and timeouts;
  the GitHub Action passes inputs via `env:` only.
- **Review correctness**: incremental re-review decides on the
  full diff (a clean new slice can no longer approve over a
  live critical); evidence matching requires real token
  overlap; removed code (e.g. a deleted auth check) is
  reviewed; APPROVE is blocked by unresolved needs-validation
  findings; finding IDs are line-shift stable; secret
  detection covers `:=`/JSON/unquoted forms, more token
  formats, and segment-aware names (`stripeKey`); the default
  7B model now runs at the small tier with its protections.
- **Hermetic**: the default cache key hashes the whole working
  tree (source edits bust the cache), plus env value hashes
  and service images; quarantine requires complete test
  evidence; cache writes are atomic and corrupt entries
  self-heal; replay restores the recorded image/env/services;
  docker infrastructure failures exit 2 and are never cached.
- **Fingerprint/run**: workflow-aware diff sees `$VAR`,
  `${{ env.* }}` and `${{ secrets.* }}` references and fails
  open on malformed workflows; `capture -o` creates parent
  directories; Go is probed from PATH; git/gcc versions parse
  correctly; fingerprints carry `format_version: 1` with
  presence-gated comparison; `--service` containers share a
  network with name aliases; non-Linux runs error clearly
  instead of silently using ubuntu.
- **Robustness**: poisoned index/cache/diff inputs no longer
  panic or hang (bounded reads, clamped ranges, validated
  state); ~1.8M fuzz executions clean.
- **Docs/pipeline**: every behaviour claim re-verified against
  code; the GitLab example verifies download checksums and
  ignores `git_commit` drift; actions SHA-pinned; CI runs
  race + govulncheck.

Behaviour changes to note: cache keys changed (old entries
miss once); PR-mode trust model (base-ref config); default
model tier for the stock 7B model is now small; fingerprint
format versioned (old baselines still compare, with skipped
comparisons noted). Tests: 124 → 313. govulncheck clean
(Go 1.26.11). Full report:
`localci-audit-2026-12-03.md` (maintainer copy).

## Review Phase 4 — always-on review service (done 2026-12-03, v0.12.0)

`localci serve`: GitLab-first webhook service (MR + note
events, secret-verified, delivery-deduped) with a per-MR
serial job queue + global concurrency cap, warm per-project
index + service learnings store, instant `@localci` commands
(review/explain/fix/dismiss/docstring), linked-issue context
(same-project refs only, bounded + redacted), docstring
generation (model or template, evidence-checked suggestions),
failure notes instead of silence, `/healthz` + `--check`.
Audit trust rules carried through: base-ref config/learnings,
SSRF-safe provider URLs, secret-redacted structured logs,
token never persisted. GitHub adapter built (HMAC + event
parsing + posting layer) with App registration pending a
working org-owner account — CI mode remains the GitHub path.
Deployed on the existing OCI VM (systemd CPU/memory caps,
Nginx + Let's Encrypt) and verified live: a throwaway MR was
reviewed automatically with zero per-repo CI config.

### v0.12.1 (2026-12-04) — live-verification fix

First live run exposed a real bug: the service's own-note
guard compared note author to the token identity, so with a
personal token (identity == MR author) every `@localci`
command was silently dropped. Own-output detection is now
marker-based (`<!-- localci-` / walkthrough marker, as
ParseCommands already enforced), with a regression test
covering identity == author and the reply-loop guard.
Verified live after redeploy: automatic review + walkthrough
+ `@localci explain` reply on the throwaway MR.

### v0.12.2 (2026-12-05) — secrets-rule false-positive fix

LocalCI's first real-world precision run — the Osier Stage 2
diff (53 files, ~20k lines) against a same-day human review —
exposed a secrets-rule defect: member-access values such as
`idempotency_key: row.idempotency_key` fired the bare-secret
rule at critical severity (22 false positives, precision
0/22 on that diff). In code files, a dotted identifier path
is now excluded from bare-secret matching (it is a
member-access expression, never a literal); config files
(env/YAML/TOML/INI/Dockerfile) keep the old behaviour
because dotted values there can be real tokens. Regression
tests cover both sides; re-running the same diff gives
0 secret findings (22 → 0).

### v0.13.0 (2026-12-05) — Phase 0 contract release

LocalCI becomes consumable by the local-ci-platform runner
through versioned binary contracts (platform Phase 0; Repo A
review of spec v0.1: hard gate passed, disputes folded into
spec v0.2). All changes additive; no exit-code, fingerprint
format, or cache-key formula changes.

- **CCR-1 contract commands**: `localci fingerprint hash`
  (canonical hash + canonical JSON), `localci cache-inputs`
  (input collection with `CollectInputsDetailed` semantics),
  `localci cache-key` (JSON request -> cache key + env hashes
  + key material). The 30 golden vectors (21 cache-key, 5
  env-hash, 4 fingerprint) are wired into the test suite as
  `internal/hermetic/testdata/cache-key-vectors.json`, so CI
  enforces byte-compatibility permanently.
- **Findings schema 1.0**: published at
  `docs/findings-schema-1.0.json` and emitted additively as
  `"schema_version": "1.0"` in `review --json` and
  `last-review.json`. Consumers display/aggregate only; they
  never upgrade severity or auto-approve on model output.
- **CCR-2 structured error channel**: `run`/`replay
  --error-json` (or `LOCALCI_ERROR_JSON=1`) appends one final
  `localci-error: {json}` stderr line classifying failures
  (`usage_error` | `infra_failure` |
  `executed_command_failed` with the real command exit code).
  Exit codes and existing output are unchanged without it.
- **Digest validation tightening**: `validDigest` accepts
  exactly `sha256:<64 lowercase hex>` and
  `sha512:<128 lowercase hex>`; other algorithm names
  (`md5:` etc.) and malformed lengths are rejected. No
  sha256 behaviour change (Decision 5 follow-up).
- Binary contract documented in `docs/CONTRACTS.md`
  (including what is explicitly not contracted:
  `diff --json`, serve internals, human output wording).

### v0.14.2 (2026-12-05) — kit re-run fixes: Ollama context + removal context

Fixes from the v0.14.1 kit re-run (T3/T4/T9/T10 green on Kiri;
two issues remained):

- **Ollama native API for Ollama endpoints**: Ollama's
  OpenAI-compatible `/v1` endpoint ignores `num_ctx`, so
  prompts silently truncated to the server default context and
  verifier JSON kept truncating despite the repair retry.
  Ollama endpoints (auto-detected loopback `:11434`, or
  `provider.api: ollama`) now use native `/api/chat` with
  `options.num_ctx` (tier default: small 8192, mid 16384;
  `provider.num_ctx` / `LOCALCI_REVIEW_NUM_CTX` overrides),
  bounded `num_predict`, and JSON format. OpenAI-compatible
  endpoints are byte-for-byte unchanged. Verifier prompts are
  budget-capped so repair turns stay inside the window.
- **Removal-aware changed symbols**: pure-removal changes now
  mark the enclosing function changed (removal insertion
  points), so its callers enter review context. Direct-caller
  snippets are assembled first and windowed on the call line —
  the token budget trims similar code before callers.
- **Guard-removal tier escalation**: deleting a conditional
  guard escalates the risk tier from trivial to lite.
- **New deterministic rule `logic/division-guard-removed`**:
  a Go division/modulo whose zero-guard on the divisor was
  removed by the diff (and not replaced) is flagged at the
  division line with the removed guard as the evidence trail.
- Eval: `go-division-guard-removed` (deterministic, caller in
  context) and `go-nil-map-call` (the kit Test 2 model
  true-positive beyond the rule set) fixtures — 18 cases,
  TP=21 FP=0 FN=0.

### v0.14.1 (2026-12-05) — kit-evidence patch

Fixes from the first real-model kit run (Fedora + Kiri +
qwen3.5:4b small tier; evidence in the goal docs):

- Review changeset excludes LocalCI state files
  (`.localci/last-review.json`, `index/`, `history.jsonl`,
  `cache/`, `fixcache/`, probe temps) — the reviewer no longer
  reviews its own previous output. Committed team files
  (review.yaml, learnings.yaml, quarantine.yaml) stay reviewable.
- Model JSON repair: one bounded retry with a repair turn when
  findings/verdict/summary/docstring JSON fails to parse
  (truncated output from small local models), explicit
  `max_tokens`, finish-reason aware. Fail-safe unchanged.
- `localci serve` resolves the GitLab identity asynchronously
  after listen — /healthz never waits on an external API call.
- Eval: `go-divide-by-zero` fixture from the kit's real-model
  Test 7 finding (16 cases, TP=18 FP=0 FN=0).
- Cache-input stability across run-written state pinned by
  regression test (kit T3 miss-miss was kit-side redirects;
  product exclusion verified correct).

### v0.14.0 (2026-12-05) — Phase 1: replay --from-platform

Repo A's Phase 1 of the platform build (gate 1 satisfied on
spec v0.2; contract v1.1 verified on v0.3; gate 2 go-ahead
5 Dec 2026, Rust M1 parked as a separate decision). Additive
only; the standalone guarantee is untouched.

- **`localci replay --from-platform <bundle.json>`**: consumes
  a platform JobResult v1.2 replay bundle (or stdin with `-`),
  validates it (required fields, enums, image grammar,
  `fingerprint_hash` integrity — mismatch rejected as
  corrupt), transforms it to history records per the spec §6
  mappings, and replays through the existing engine:
  `image_actual` verbatim (digest-pinned, never a derived
  tag), first failed step by default (`--step` to choose),
  services/TZ/locale/env-names from the bundle, fingerprint
  diff printed as for history replay.
- **Fail-closed echo rule**: an executed step must carry
  exactly one `command`/`script` echo — from the bundle, or
  from `--jobspec` for pre-v1.2 bundles. Both or neither →
  exit 2 with no partial replay (the JobResult schema does
  not yet machine-enforce the echo; Repo A v0.3 verification
  dispute D2).
- **Acceptance test**: the spec's golden bundle round-trips
  permanently in the test suite (transform → select → dry-run
  reproduces digest image + digest service + command), with
  sabotage proofs for the image rule, the echo guard, and the
  cached mapping.
- **Real-Docker proof**: replay executed end-to-end on the
  OCI VM (Docker 29.1.3, linux/arm64) — digest-pinned image,
  live service over the replay network, recorded exit code
  passed through. The dry-run/fake-docker label for replay's
  container path is retired for argv-form commands on that
  host class; script-form real execution shares the path and
  stays labelled.

### v0.16.0 (2026-12-10) — Phase 5 M2: compose-exposure + unbounded-body rules

The last solo-build item: the two pattern-detectable findings
from the Osier Stage 2 human review become deterministic rules.
`compose/port-exposure-dev-bypass` (critical) flags a compose
service publishing a port on all interfaces — or using host
networking — while a dev/auth-bypass env flag is enabled in
the same file; loopback binds, unpublished ports, generic dev
flags (DEV_MODE, DEBUG) and interpolated values stay silent.
`http/unbounded-request-body` (warning) flags HTTP bodies read
into memory with no size limit: Go `io.ReadAll` on `.Body`
(AST-level, alias- and bound-aware), Rust `to_bytes`/`collect`
without a limit, Python `get_data`/`body()`/`read()`, and JS
`getRawBody` without a limit, `limit: Infinity`, and unguarded
data-event accumulation. Bounded forms (MaxBytesReader,
LimitReader, Limited, MAX_CONTENT_LENGTH, real limit options)
stay silent. Findings schema stays 1.0 — new rule ids under
existing categories (`other`, `resource-leak`); no contracted
surface changed. Eval cases added for both rules; kit Test 14
covers them end to end.

### v0.15.1 (2026-12-09) — stranger first-run wording fixes

Wording-only patch from the stranger first-run test: `localci
review .` now names the next step (`localci review` here, or
`-dir DIR` elsewhere) instead of dead-ending on "takes no
positional arguments", and a clean-tree review explains that
review is diff-based, pointing to `-staged` and `-base <ref>`.
Exit codes and the CCR-2 error structure are unchanged; no
contract surface moved.

### v0.15.0 (2026-12-09) — Rust M1: cross-file review for Rust

Rust joins Go in the deterministic cross-file layer. The spike
extractor is productionised: stateful literal/comment stripping
(multi-line raw strings, nested block comments, char literals
vs lifetimes), body-span detection that survives destructuring
patterns and array return types, trait-aware method resolution
(a trait declaration and its impls collapse to one logical
method; trait methods inherit trait visibility), and a
cfg-duplicate skip so cfg-variant definitions are never
guessed at. `cross-file/signature-change` now covers Rust
free functions and methods, including trait-in-scope callers.

Hardening evidence: adversarial fixtures for the ambiguity
guard, cfg variants, where-clause bounds and raw strings, each
sabotage-proved (removing the guard turns its test red); a
second-codebase fuzz over the rust standard-library subset
(4,325 files, 95,851 symbols, 791k references, zero invalid
spans; two extractor bugs found and fixed by the fuzz).
Measured on Osier: 1,320 symbols / 19,178 references over 55
Rust files.

Two kit-evidence riders ship in the same release:

- **Cross-line model/rule dedupe**: same-category findings
  whose spans overlap or sit within two lines merge into one
  finding keeping the rule's severity and wording; the model's
  fix is carried when the rule anchor lies inside the model's
  validated span.
- **Multi-line evidence**: verbatim evidence spanning a short
  consecutive line range anchored at the cited line now
  validates (the T7 discard class), with the range recorded
  as the finding's end line. Fabricated tokens still fail:
  multi-line quotes must match verbatim, not by token bag.

`cross-file/missing-test-update` is now gated on a signature
delta — body-only edits and pure renames no longer trigger it.
Index format moves to version 4 (rebuild once after upgrade;
reviews auto-refresh). No findings-contract change (schema
1.0 untouched). Kit Test 13 covers the Rust cross-file path
deterministically.

### CI: Jenkins primary (2026-12-05)

GitLab Free shared-runner minutes were exhausted (4 Dec 2026),
so primary CI moved to Jenkins on the OCI VM (same controller as
Osier): job `localci` polls the GitLab mirror every ~5 minutes
and runs vet + gofmt check + `go test -count=1 ./...` +
`govulncheck ./...` + a six-target cross-build with archived
release archives and `checksums.txt` (`Jenkinsfile` in the repo
root; docs-only changes skip the heavy stages). GitLab CI is
demoted to a fallback; the GitHub Action remains `@v0.7.4`.
No version bump — CI plumbing only.

## Non-goals

- Running full GitHub Actions workflows locally
- Collecting env var values or secrets by default — values only with
  an explicit `--include-values` opt-in for named vars; never secrets
- A hosted multi-tenant service (self-hosted single-tenant
  `localci serve` is supported; state is namespaced per
  project so hosting remains possible later)
