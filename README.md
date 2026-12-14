<p align="center">
  <img src="assets/logo.svg" alt="LocalCI logo" width="180">
</p>

# LocalCI

[![CI](https://github.com/Ciago-Technologies/local-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/Ciago-Technologies/local-ci/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%2F%20MIT-blue)](LICENSE-APACHE)

**Find out locally why CI will fail — before you push. And review the diff before anyone else has to.**

LocalCI is a local-first CI debugger and pre-push code reviewer
from [Ciago Technologies](https://github.com/Ciago-Technologies).
It is **free** — no paid tier, no seats, no CI-minutes wall:
your machines, unlimited runs. Usage is measured, never
blocking.

![LocalCI demo](docs/demo.gif)

Run the demo yourself: `./scripts/demo.sh` — no Docker needed.

LocalCI does two jobs, both before the push:

1. **Environment debugging.** Tests pass on your laptop, fail in
   CI (or the opposite). Instead of guessing — Node version?
   timezone? a missing env var? a file that differs only by
   case? — LocalCI fingerprints both environments and diffs
   them, with a concrete fix per difference. It is deliberately
   **not** an `act`-style pipeline runner: don't run all of CI
   locally, find the difference.
2. **Code review.** `localci review` reviews your diff on your
   machine — deterministic rules, your project's linters,
   cross-file checks against a local repo index, then a model
   pass (local Ollama or your own key) whose findings must cite
   real code and survive an adversarial verifier. In CI it
   posts inline PR/MR review comments with a walkthrough,
   one-click fixes and a real review state.

One static Go binary, no daemon, no server required. Works for
Go, Node, Python, Rust, Java, Ruby, .NET, Bun, Deno — any repo
with CI.

## Quick start

```bash
# 1. Why would CI fail? Fingerprint both sides and diff.
localci capture -o local.json     # on your laptop
localci capture -o ci.json        # in CI
localci diff local.json ci.json   # exit 1 when they differ

# 2. Review the change before you push.
localci review                    # working-tree changes
localci review --staged           # staged only
localci review --no-model         # deterministic layer only, offline

# 3. Reproduce a failure in the CI-matching container.
localci run -- npm test
localci replay --last-failed
```

```text
Found 7 difference(s) — local vs CI (2 critical, 3 warning, 2 info):
  [critical] env:STRIPE_KEY: local = set, CI = (missing)  (missing in CI)
      Fix: Add STRIPE_KEY in repo Settings > Secrets and variables > Actions, then re-run the workflow.
  [critical] lockfile:package-lock.json: local = a1b2c3d4e5f6, CI = d4e5f6a1b2c3  (lockfile changed — run the package manager install step again)
      Fix: Re-run `npm ci` locally and commit the updated package-lock.json.
  [warning] runtime:node: local = 20.11.0, CI = 20.9.0
      Fix: Pin node-version: 20.9.0 in actions/setup-node, or update your local node to 20.9.0.
  [warning] timezone: local = Asia/Kolkata, CI = UTC
      Fix: Set TZ: UTC in the workflow job env, or run tests locally with TZ=UTC to match CI.
```

No secrets by default: LocalCI records env var **names** only;
values are recorded only for vars you explicitly name with
`--include-values` — never name a secret there, because opted-in
values appear in diffs and PR comments (SARIF output redacts
them).

> Use it as a GitHub Action with `uses: Ciago-Technologies/local-ci@v0.7.4`
> (the Action stays on v0.7.4 until the next GitHub tag; the standalone
> binaries below are v0.16.1). Note: the GitHub Marketplace listing
> published at v0.4.1 is not currently reachable (checked 2026-12-02);
> the Action itself works directly from the repo.
> Docs: [Reference](docs/REFERENCE.md), [Review](docs/REVIEW.md),
> [Action](docs/ACTION.md), [Run a step locally](docs/RUN.md),
> [GitLab](docs/GITLAB.md), [Hermetic runs](docs/HERMETIC.md),
> [Serve](docs/SERVE.md), [Demo](docs/DEMO.md),
> [Contracts](docs/CONTRACTS.md).

## Install

### Download a prebuilt binary (v0.16.1)

Prebuilt binaries for Linux, macOS and Windows (amd64 + arm64) are on the
[GitLab v0.16.1 release](https://gitlab.com/ciago-technologies-group/local-ci/-/releases/v0.16.1):

- Linux: [localci_linux_amd64.tar.gz](https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/localci_linux_amd64.tar.gz) · [localci_linux_arm64.tar.gz](https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/localci_linux_arm64.tar.gz)
- macOS: [localci_darwin_amd64.tar.gz](https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/localci_darwin_amd64.tar.gz) · [localci_darwin_arm64.tar.gz](https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/localci_darwin_arm64.tar.gz)
- Windows: [localci_windows_amd64.zip](https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/localci_windows_amd64.zip) · [localci_windows_arm64.zip](https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/localci_windows_arm64.zip)

Verify your download against the published checksums before running it:

```bash
curl -LO https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/v0.16.1/checksums.txt
# checksums.txt lists every release archive; check only your file's line:
grep " localci_linux_amd64.tar.gz$" checksums.txt | sha256sum -c -
# macOS: grep " localci_darwin_arm64.tar.gz$" checksums.txt | shasum -a 256 -c -
tar -xzf localci_linux_amd64.tar.gz
./localci --version           # localci 0.16.1
```

Current downloads are checksum-verified only. Cosign signatures
and SBOMs are configured in `.goreleaser.yml` and will accompany
the next GitHub release; the GitLab releases stay checksum-only
until then.

### Install with Go

```bash
go install github.com/Ciago-Technologies/local-ci@latest
local-ci --version   # go install names the binary local-ci (module name)
```

Note: `go install` resolves via GitHub tags, which currently
lag the GitLab releases (v0.7.4 vs v0.16.1) — the release
binary above gets you the current review and hermetic
features. The binary name difference (`local-ci` vs `localci`)
is only the file name; behaviour is identical.

Or build from source (Go 1.23+):

```bash
git clone https://github.com/Ciago-Technologies/local-ci.git
cd local-ci
go build -o localci .
./localci --help
```

**Platform support:** Linux is verified in CI. macOS code paths
are present (memory via `sysctl`, OS release via `sw_vers`) but
real-Mac verification is still open — see
[GOOD_FIRST_ISSUES #1](docs/GOOD_FIRST_ISSUES.md) and
`scripts/verify-macos.sh`. Windows binaries are provided:
`capture`, `diff` and `review` work natively; `localci run`
needs a Linux Docker host (Docker Desktop/WSL) — running
containers natively on Windows is not supported, and a
non-Linux fingerprint is refused by `run` with a clear error.

## Code review — before you push

`localci review` is an auto code reviewer that runs on your
laptop before the push, and posts inline comments on PRs/MRs
in CI. The design is precision-first: findings must cite real
code and survive a verifier whose job is to disprove them.
Dismissed findings stay dismissed via `.localci/learnings.yaml`.

### Modes

```bash
localci review              # working-tree changes vs HEAD (incl. untracked new files)
localci review --staged     # staged changes only
localci review --base main  # branch vs base ref (git diff main...HEAD)
localci review --pr         # CI: post inline PR/MR review + walkthrough
localci review --json       # findings as JSON (schema 1.0)
localci review --fix        # apply confirmed suggestions locally
localci review --fix --verify  # apply only fixes that pass verification
localci review --no-model   # deterministic layer only (fully offline)
localci review --no-context # diff-only, no repo index
localci review --fail-on critical   # gate: exit 1 at/above this level
localci review --dismiss <id>       # dismiss a finding (adds a learning)
localci review --eval internal/review/testdata/eval  # score on golden fixtures
```

### What it checks

**Deterministic layer** (ground truth, never second-guessed):

- **Built-in rule pack** — hardcoded secrets, SQL injection by
  string building, unescaped HTML (XSS), unsafe type
  assertions, map-index derefs, ignored errors, empty
  catch/except, unsynchronised shared mutable state, Go parse
  errors, security-relevant removals, removed division guards,
  and (v0.16.0) compose ports published on all interfaces with
  a dev/auth-bypass flag enabled, and HTTP bodies read without
  a size limit (Go/Rust/Python/JS). Full catalogue with
  severities and example triggers:
  [REFERENCE.md](docs/REFERENCE.md#rule-catalogue).
  Precision guards (v0.16.1, from measured false positives on
  real PRs): evidently-dummy secret values (`Password:
  "password"`, `password123`, single dictionary words) in test
  fixtures and prose in docstrings/block comments do not fire,
  while real-format or high-entropy secrets fire everywhere
  (a trivial value in production code fires at warning); the
  same secret value repeated in one file is one finding
  listing every line; security-removal findings are verified
  against HEAD first, so a guard that moved or was reformatted
  does not fire, and test-file cleanup removals never fire.
- **Your project's linters** when on `PATH` — `gofmt`,
  `staticcheck`, `golangci-lint`, `eslint`, `ruff` — findings
  filtered to added lines, run with a scrubbed environment and
  a timeout.
- **Cross-file checks** powered by the local repo index
  (`localci index`): an exported signature changed with stale
  callers (Go and Rust, including trait methods), a removed
  symbol still referenced, exported API changes without a test
  update. The index also supplies definitions, callers, tests
  and similar code as context for the model pass (BM25
  retrieval, optional embeddings blending).

**Model layer** — a local Ollama model by default, or any
OpenAI-compatible endpoint with your key (BYOK). Every model
finding then runs the accuracy pipeline:

1. **Evidence validation** — the cited snippet must match the
   real file (multi-line evidence supported); findings whose
   evidence does not check out are discarded.
2. **Dual-framing verification** — the finding is verified
   twice, once asked to refute and once to confirm, and the
   verdicts combined. On the small model tier, high-severity
   findings must survive twice.
3. **Deterministic refutation check** — a verifier rejection
   only stands if its stated reason is actually substantiated
   by the code (the guard it claims exists really is present).
4. **Judge pass** — dedupe (including cross-line duplicates),
   confidence thresholds, the small-model severity cap
   (model-only criticals become warnings; deterministic
   findings are never capped), and learnings suppression.

Fixes are verified where possible — parse/vet, plus affected
tests in a fingerprint-matched container where a test command
is known; without Docker they are still offered, marked
unverified (and one-click fixes on sensitive paths are
withheld until verification passes).

### Depth: change tiers and model tiers

Every change set is also classified by risk — **Trivial**
(≤10 added lines, ≤20 files), **Lite** (≤100 added lines),
**Full** (anything larger, or any sensitive path: auth,
payments, crypto, migrations, CI config). The classification
is reported in the output and drives the walkthrough (effort
estimate, change diagram); sensitive paths and migrations are
never filtered out of the review, and a diff that removes a
conditional guard is escalated Trivial → Lite so a 3-line
deletion that introduces a divide-by-zero is never treated as
trivial. The model pass itself runs at every tier — what
changes with the model tier below is chunking, verification
strictness and severity caps.

Depth also depends on the model — stated honestly:

| Tier | Example models | Expected review level |
|---|---|---|
| Small local (7B–8B) | qwen2.5-coder:7b | **Medium** — obvious bugs and missing error handling; deterministic layer carries more weight |
| Mid local (14B–32B) | qwen2.5-coder:32b | **Good** — most everyday findings |
| Frontier BYOK | Claude / GPT-class, your key | **Deep** — best subtle-issue recall |
| Routed | local + frontier on high-risk files | **Deep where it matters** |

### Setup

Zero-config works with a local Ollama:

```bash
ollama pull qwen2.5-coder
localci index     # build the repo index (review also refreshes it)
localci review
```

Configure via `.localci/review.yaml` or environment
(env wins over file):

```yaml
provider:
  base_url: http://localhost:11434/v1
  model: qwen2.5-coder
tier: small            # small | mid | frontier | routed
fail_on: warning       # critical | warning | info | never
approve_when_clean: false
```

```bash
export LOCALCI_REVIEW_BASE_URL=https://api.example.com/v1
export LOCALCI_REVIEW_MODEL=your-model
export LOCALCI_REVIEW_API_KEY=...        # keys come from env, never the file
```

API keys are never read from the config file — config names
the env var, so configs stay committable — and CI credential
names (`GITHUB_TOKEN`, `CI_JOB_TOKEN`, …) are refused as key
sources. Full config reference:
[REFERENCE.md](docs/REFERENCE.md#review-config--localcireviewyaml)
and [REVIEW.md](docs/REVIEW.md).

### PR mode, review states and `@localci` commands

In CI (`--pr`), the walkthrough comment carries a changes
table, a Mermaid diagram of the change (from the symbol
graph), findings grouped by severity with one-click suggestion
blocks (GitHub ```` ```suggestion ```` / GitLab
```` ```suggestion:-N+0 ````), pre-merge checks (title format,
description, changelog, no new TODOs, test coverage, binary
files), and a real review state — `REQUEST_CHANGES` on
criticals or failed required checks, `APPROVE` only when you
opt in with `approve_when_clean: true`. Re-reviews are
incremental: already-posted findings are not re-posted, and
resolved ones are reported.

The PR author can drive it from comments: `@localci review`,
`@localci explain <id>`, `@localci fix <id>`,
`@localci dismiss <id> [note]`. Dismissals become learnings —
commit `.localci/learnings.yaml` to share them repo-wide.

**Trust model** (non-negotiable): in PR mode, config and
learnings load from the **base ref**, never the PR head — a PR
cannot weaken its own gate. Findings carry evidence, redacted
at construction (a hardcoded-secret finding never republishes
the secret). Model-only findings are capped at warning on the
small tier, and nothing auto-approves on model output alone.

Setup, provider examples, small-model rules and PR-mode tokens:
[docs/REVIEW.md](docs/REVIEW.md). Design practices:
[docs/REVIEW_PRACTICES.md](docs/REVIEW_PRACTICES.md).

## Environment debugging — capture, diff, run

```bash
localci capture -o local.json   # on your laptop, in your repo
localci capture -o ci.json      # in CI, same command
localci diff local.json ci.json # exit 0 match, 1 differences

localci diff --json local.json ci.json                 # machine-readable
localci diff --sarif -o out.sarif local.json ci.json   # SARIF 2.1.0 for code scanning
localci capture --dir /path/to/repo                    # fingerprint another directory
localci capture --include-values NODE_ENV,TZ -o local.json  # opt-in values, safe vars only

# Workflow-aware: only warn about runtimes / env vars the jobs
# in .github/workflows actually use (--show-unused reveals the rest):
localci diff --workflows .github/workflows local.json ci.json

# Matrix builds: one baseline per cell, picked automatically:
localci diff --baseline-dir .localci ci.json
```

Example output (workflow-aware — 7 raw differences, 3 that matter;
real output from `./scripts/demo.sh`):

```text
Found 3 difference(s) — local vs CI (2 critical, 1 warning, 0 info):
  [critical] env:STRIPE_KEY: local = set, CI = (missing)  (missing in CI)
      Fix: Add STRIPE_KEY in repo Settings > Secrets and variables > Actions, then re-run the workflow.
  [critical] lockfile:package-lock.json: local = a1b2c3d4e5f6, CI = d4e5f6a1b2c3  (lockfile changed — run the package manager install step again)
      Fix: Re-run `npm ci` locally and commit the updated package-lock.json.
  [warning] runtime:node: local = 20.11.0, CI = 20.9.0
      Fix: Pin node-version: 20.9.0 in actions/setup-node, or update your local node to 20.9.0.
4 difference(s) hidden — not used by any workflow job (use --show-unused to see them).
```

Each difference has a severity: **critical** (missing env/runtime,
major version change, lockfile drift), **warning** (minor version
drift, timezone, locale), **info** (CPU/memory — a laptop and a CI
runner rarely have the same hardware).

### What gets fingerprinted

- Runtime versions: Go, Node, Python, Rust, Java, Ruby, .NET, Bun, Deno — each probed from the binary on PATH (Go from `go version`, not from LocalCI's own build toolchain)
- CI tools: git, docker, make, gcc, curl versions when present
- OS, arch, OS release (`ubuntu 24.04`), CPU / memory, runner image
- Timezone (resolved for real: `TZ` env, then the `/etc/localtime` link, then the UTC offset — never Go's `Local` placeholder), locale
- Env var names only by default; values only for vars you explicitly name with `--include-values` (opted-in values appear in diffs/PR comments; SARIF redacts them)
- Lockfile hash **plus which packages changed** (`react 18.2.0 → 18.3.0, axios added`) — package-lock, yarn, pnpm, Cargo, poetry, Gemfile, composer, go.sum, Pipfile
- Services from the workflow (`postgres:16`), Dockerfile base image
- Git commit, file case-sensitivity, line endings, executable files, symlinks

One capture side effect to know about: to probe filesystem
case-sensitivity, `capture` briefly creates a temp file
(`.localci-case-*`) in the target repo and removes it again.
Fingerprints carry `format_version: 1`; fields a capture could
not probe are omitted rather than guessed, and older
pre-format fingerprints still load (compatibility is
presence-gated per field). `capture -o` creates parent
directories as needed. Field-by-field reference:
[REFERENCE.md](docs/REFERENCE.md#fingerprint-json).

### Run a failing step locally

```sh
# One command in the CI-matching container (repo mounted at /work):
localci run -- npm test

# One workflow step's run: script, in the container matching its job:
localci run --workflow .github/workflows/ci.yml --job test --step Test

# With a service, and a dry run to see the docker command first:
localci run --service postgres:16 -- npm test
localci run --dry-run -- npm test
```

The image is picked from `--image`, the CI fingerprint's runner
image, the repo Dockerfile, the job's `runs-on` label, or the
`ubuntu:24.04` default. Docker is required. No host env vars are
passed unless you name them with `--env NAME` or `--env NAME=VALUE`
(values are never printed). `uses:` steps can't run here. Job
`services:` start with `--service postgres:16` (left running
afterwards). Full details: [docs/RUN.md](docs/RUN.md).

## Hermetic runs — cache, flaky quarantine, replay

Every real (non-dry-run) `localci run` is recorded against the
exact environment fingerprint it ran under. That fingerprint
hash then keys a job cache, flaky-test detection, and
one-command replay of failures:

```bash
localci run --cache -- go test ./...   # same env + job + tree = cached result
localci flaky                          # tests that pass AND fail on identical env+commit+tree
localci flaky quarantine               # write .localci/quarantine.yaml
localci run --quarantine -- go test -json ./...  # exit 0 if only quarantined tests fail (complete evidence)
localci replay --last-failed           # re-run the last failure in its recorded env
localci replay --from-platform bundle.json  # replay a platform job failure from its JobResult bundle
localci cache list                     # inspect cached results
localci cache prune --older-than 30d   # drop old entries
```

The cache key is the fingerprint hash + job + command + image +
whether the command ran as a workflow script + the working tree
the job reads (every tracked and untracked non-ignored file,
content-hashed; `--cache-inputs` adds more globs) + env
assignments hashed as `NAME=sha256(value)` + service images —
env var *values* are hashed into the key, never stored. Flaky
means proven: same fingerprint hash, commit, image, command,
env and tree, both outcomes — so real regressions are never
mistaken for flakes, and quarantine only excuses runs whose test
evidence is complete (no build failures or panics hiding behind
it). Replay uses the recorded image when available, else the
official runtime image at the recorded version (`golang:1.23`,
`node:20.11`, …), applies the recorded timezone/locale and
services, and shows the fingerprint diff it compensates for.
Platform bundles are replayed fail-closed: the recorded image
is used verbatim and a bundle without a trustworthy command
echo is rejected rather than guessed at. Full details and
honest limits: [docs/HERMETIC.md](docs/HERMETIC.md).

## Always-on review service — `localci serve`

Don't want a CI job in every repo? Run the reviewer as a
service: GitLab webhooks trigger automatic MR reviews and
instant `@localci` commands (including `@localci docstring`
for doc-comment suggestions), with a warm repo index,
service-side learnings, and linked-issue context — no
per-repo CI configuration.

```bash
export LOCALCI_GITLAB_TOKEN=glpat-...
export LOCALCI_WEBHOOK_SECRET=$(openssl rand -hex 32)
localci serve --config serve.yaml --check
localci serve --config serve.yaml
```

The service works with no model at all (`provider.mode: none`
— deterministic rules + linters + cross-file checks + repo
context; this is the mode Ciago's own deployment runs), with a
local Ollama model, or with a BYOK cloud key. Deployment
(systemd unit with resource caps, Nginx/Caddy examples,
webhook setup, security model): [docs/SERVE.md](docs/SERVE.md).

## CI integration

### GitHub Action

On every PR, capture in CI and compare with a baseline committed from your laptop:

```bash
localci capture -o .localci/local.json
git add .localci/local.json && git commit -m "Add LocalCI baseline"
```

Then copy `examples/pr-check.yml` to `.github/workflows/localci.yml` in your repo:

```yaml
name: LocalCI

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  localci:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - name: LocalCI — local vs CI
        uses: Ciago-Technologies/local-ci@v0.7.4
        with:
          local-fingerprint: .localci/local.json
          fail-on-diff: 'true'
          comment-on-pr: 'true'
```

The action diffs CI against the baseline, comments the diff on
the PR, uploads the CI fingerprint and the diff as artifacts,
and fails the check when they differ. Set `fail-on-diff:
'false'` to warn instead. **Matrix builds:** capture one
baseline per cell (`.localci/ubuntu-node20.json`,
`.localci/macos-node22.json`, …) and use `baseline-dir:
.localci` — the action picks the baseline matching each
runner. See `examples/pr-check-matrix.yml`. The diff also
warns when the baseline is older than 30 days. Full setup,
inputs, and FAQ: [docs/ACTION.md](docs/ACTION.md).

For PR *review* in GitHub Actions, run the current binary's
`localci review --pr` in a job — see
[docs/REVIEW.md](docs/REVIEW.md#github-actions).

### GitLab CI

LocalCI is just a Go binary — no GitHub-only features. Copy
`examples/gitlab-ci.yml` to `.gitlab-ci.yml`:

```yaml
stages:
  - test

localci-check:
  stage: test
  image: golang:1.23
  variables:
    LOCALCI_VERSION: "v0.16.1"
  script:
    - |
      BASE="https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/$LOCALCI_VERSION"
      curl -fsSL -o localci_linux_amd64.tar.gz "$BASE/localci_linux_amd64.tar.gz"
      curl -fsSL -o checksums.txt "$BASE/checksums.txt"
      grep " localci_linux_amd64.tar.gz$" checksums.txt | sha256sum -c -
      tar -xzf localci_linux_amd64.tar.gz
    - export PATH="$PWD:$PATH"
    - localci capture -o ci.json
    - localci diff --ignore git_commit .localci/local.json ci.json
  artifacts:
    when: always
    paths:
      - ci.json
```

The full example also posts the diff as an MR note (needs a
project access token with the `api` scope as the masked CI/CD
variable `LOCALCI_GITLAB_TOKEN` — a plain `CI_JOB_TOKEN` gets
HTTP 401 from the notes endpoint, verified live 2026-12-02)
and handles workflow-aware filtering. MR *review* works the
same way with `localci review --pr` — see
[docs/GITLAB.md](docs/GITLAB.md) and
[docs/REVIEW.md](docs/REVIEW.md#gitlab-ci).

## Binary contracts — for automation and the platform runner

Other programs can consume LocalCI through versioned CLI
contracts (all payloads carry `schema_version: "1.0"`):
`localci fingerprint hash`, `localci cache-inputs`, and
`localci cache-key` expose the fingerprint hash, input
collection, and cache-key computation as JSON in/out —
byte-compatible with the golden test vectors in
`internal/hermetic/testdata/`. `run`/`replay --error-json`
adds a structured failure line without changing exit codes.
The findings JSON is pinned by
[docs/findings-schema-1.0.json](docs/findings-schema-1.0.json),
and `replay --from-platform` consumes platform JobResult
bundles fail-closed. Full contract:
[docs/CONTRACTS.md](docs/CONTRACTS.md). Every command and flag:
[docs/REFERENCE.md](docs/REFERENCE.md).

## Honest limits

What LocalCI does not do yet, stated plainly:

- **No real-world accuracy numbers yet.** Review precision is
  measured on golden fixtures with a fake provider (seeded
  issues) — a pipeline check, not a claim about your codebase.
  The deterministic layer's recall against human-found issues
  is unproven; semantic findings are out of rule scope.
- **Name-based symbol resolution.** The repo index resolves
  symbols by name, not full type checking — two same-named
  symbols in different packages can be conflated, and
  cross-file findings inherit that limit.
- **Image identity by tag.** `run` selects images by tag; a
  tag can move under you. Digest pinning is a joint milestone
  with the LocalCI platform and is not shipped yet. (Platform
  replay already uses the recorded `image_actual` verbatim.)
- **Cache entries are not signed.** The local cache trusts
  your own machine; cryptographic signing for shared caches is
  a joint platform milestone, not shipped.
- **Model depth varies.** Small local models get the
  medium-depth treatment with severity caps; subtle-issue
  recall needs a mid/frontier model. With no model reachable,
  review degrades to the deterministic layer and says so.
- **Fix verification's container stage needs Docker**; without
  it, verification degrades to parse/vet and marks fixes
  unverified.
- **Linked-issue context is serve-mode only**; CI mode uses
  the PR title/body. GitHub review-thread resolution on
  `@localci dismiss` is not implemented yet (GitLab
  discussions resolve today).
- **Distribution gaps.** The GitHub Action is frozen at
  `@v0.7.4` and the Marketplace listing is currently
  unreachable; current releases are the GitLab binaries above.
  Releases are checksum-verified only (Cosign/SBOM configured,
  not yet attached). Real-Mac verification is still open.

## CI

This repo's primary CI is a Jenkins job (`localci`) on Ciago's OCI
VM: it polls the GitLab mirror every ~5 minutes and runs
`go vet`, a `gofmt` check, `go test -count=1 ./...`,
`govulncheck ./...`, and a six-target cross-build
(linux/darwin/windows × amd64/arm64) whose archives and
`checksums.txt` are kept as build artifacts (see the `Jenkinsfile`
in the repo root; docs-only changes skip the heavy stages).
GitLab CI is demoted — the Free shared-runner minutes were
exhausted, so Jenkins is the pipeline of record. The GitHub Action
remains at `@v0.7.4` until the next GitHub tag; release binaries
come from the GitLab releases linked above.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues to pick up
are listed in [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md).

## License

Dual-licensed under **Apache-2.0 / MIT**, per Ciago Technologies org policy. See `LICENSE-APACHE` and `LICENSE-MIT`.
