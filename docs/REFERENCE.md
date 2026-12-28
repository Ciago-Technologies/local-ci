# LocalCI reference

Complete command, flag, configuration and rule reference for the
`localci` binary (v0.17.3). Every flag below is taken from the
binary's own help output (`localci <command> --help`); every rule
ID is taken from the source (`internal/review/rules.go`,
`crossfile.go`, `docstring.go`). For the product overview start
with the [README](../README.md); for the versioned automation
surface see [CONTRACTS.md](CONTRACTS.md).

## Conventions

- `localci --help` prints the full usage summary;
  `localci --version` prints the version (e.g. `localci
  0.17.3`). Every subcommand accepts `--help` for its own flag
  list (the source of the tables below).

- One static binary, no daemon required (except `localci serve`,
  which is the daemon form of the reviewer).
- Flags accept one or two dashes (`-dir` and `--dir` are the
  same). Boolean flags take no value (`--json`) or an explicit
  one (`--json=true`).
- Repeatable flags are marked **(repeatable)**; pass them once
  per value.
- Anything after a bare `--` is the command to run, verbatim
  (`run`, and `replay --fingerprint … -- <command...>`).
- Human-readable output wording may change in minor releases.
  Exit codes, the contract commands and the findings JSON
  (schema 1.0) are the stable surface — see
  [CONTRACTS.md](CONTRACTS.md).

### Exit codes (all commands)

| Code | Meaning |
|---|---|
| `0` | Success: no differences (`diff`), no findings at/above the gate (`review`), report printed (`flaky`, `cache list`, `index --status`), config valid (`serve --check`) |
| `1` | `diff` found differences, or `review` found findings at/above `--fail-on` |
| `2` | Usage or I/O error (bad flags, missing files, invalid config, unknown command) |
| passthrough | `run` and `replay` exit with the container command's own exit code |

`run`/`replay` accept `--error-json` (or `LOCALCI_ERROR_JSON=1`):
on failure one final stderr line `localci-error: {json}`
classifies the failure (`usage_error` | `infra_failure` |
`executed_command_failed`, with the command's real exit code).
Exit codes are unchanged with or without it. See
[CONTRACTS.md](CONTRACTS.md#structured-error-channel-ccr-2-since-v0130).

---

## `localci capture`

Capture an environment fingerprint as JSON. Writes to stdout
unless `-o` is given.

```text
localci capture [--dir DIR] [-o FILE] [--include-values VAR,...]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-dir` | string | `.` | Directory to fingerprint (repo root) |
| `-o` | string | stdout | Write JSON to FILE instead of stdout (parent directories are created) |
| `-include-values` | string | — | Comma-separated env var names whose **values** to record (e.g. `NODE_ENV,TZ`) |

Behaviour:

- Records env var **names only** by default. Values are recorded
  only for vars named in `-include-values` — never name a
  secret: opted-in values appear in diffs and PR comments
  (SARIF output redacts them).
- Fields that cannot be probed are omitted rather than guessed.
  Fingerprints carry `format_version: 1`; older pre-format
  fingerprints still load (compatibility is presence-gated per
  field).
- One side effect: to probe filesystem case-sensitivity,
  `capture` briefly creates a temp file (`.localci-case-*`) in
  the target repo and removes it again.
- What is captured: see
  [Fingerprint JSON](#fingerprint-json) below and
  [What gets fingerprinted](../README.md#what-gets-fingerprinted).

Exit codes: `0` on success, `2` on error.

## `localci diff`

Compare two fingerprints. Exits `1` when differences are found,
`0` when they match.

```text
localci diff [--json] [--sarif] [--sarif-out FILE] [--workflows DIR] [--show-unused] <a.json> <b.json>
localci diff [--json] [--baseline-dir DIR] <ci.json>
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-json` | bool | false | Print differences as JSON (unversioned shape — see [Diff JSON](#diff-json-unversioned)) |
| `-sarif` | bool | false | Print differences as SARIF 2.1.0 (GitHub code scanning / GitLab) |
| `-sarif-out` | string | — | Write SARIF to FILE (with `-sarif`) |
| `-o` | string | — | Same as `-sarif-out` |
| `-workflows` | string | — | Workflow directory (e.g. `.github/workflows`): hide differences in things no workflow job uses |
| `-show-unused` | bool | false | With `-workflows`, show the hidden differences too |
| `-ignore` | string | — | Comma-separated diff fields to drop, e.g. `git_commit` (a baseline's commit always differs from a PR head, so the GitHub Action ignores it) |
| `-baseline-dir` | string | — | Pick the baseline from DIR that best matches the CI fingerprint (matrix support: one baseline per OS/runtime cell), then compare. Takes one positional arg, the CI fingerprint. Warns when the baseline is older than 30 days |

Each difference has a severity: **critical** (missing
env/runtime, major version change, lockfile drift), **warning**
(minor version drift, timezone, locale), **info** (CPU/memory),
plus a concrete fix line.

Exit codes: `0` match, `1` differences found, `2` error.

## `localci run`

Run one command in a Docker container matching the CI
environment. The repo is mounted at `/work`; the exit code is
the command's. Docker is required.

```text
localci run [--image IMG] [--dir DIR] [--fingerprint ci.json]
            [--env NAME[=VALUE] ...] [--service IMAGE ...] [--dry-run] -- <command...>
localci run --workflow FILE --job JOB --step NAME [--dir DIR] [--env ...] [--dry-run]
localci run --cache [--cache-dir DIR] [--cache-inputs GLOB ...]
            [--cache-artifacts DIR] [--junit FILE] [--quarantine]
            [--name JOB] -- <command...>
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-image` | string | — | Container image (overrides all image selection) |
| `-dir` | string | `.` | Repo directory to mount at `/work` |
| `-fingerprint` | string | — | CI fingerprint JSON, used to pick the image |
| `-env` | value **(repeatable)** | — | Env var to pass into the container: `NAME` (from host) or `NAME=VALUE`. Values are never printed |
| `-service` | value **(repeatable)** | — | Service image to start detached first, e.g. `postgres:16` or `db=postgres:16`; left running afterwards |
| `-service-env` | value **(repeatable)** | — | Env var for service containers: `NAME=VALUE` (or `NAME` from host); applied to every `-service` |
| `-dry-run` | bool | false | Print the docker command instead of running it |
| `-workflow` | string | — | Workflow file to take a step from |
| `-job` | string | — | Job name (with `-workflow`) |
| `-step` | string | — | Step name (with `-workflow`). Only `run:` steps — `uses:` steps can't run here |
| `-name` | string | workflow job, else the command | Job name for cache/history |
| `-cache` | bool | false | Hermetic run: cache the result by fingerprint + job + working tree + env + services; a hit replays the stored outcome without running |
| `-cache-dir` | string | `<dir>/.localci/cache` | Cache directory (relative paths resolve against `-dir`) |
| `-cache-inputs` | value **(repeatable)** | — | Glob of extra files the result depends on, added to the working-tree inputs (relative to `-dir`, `**` supported) |
| `-cache-artifacts` | string | — | Directory whose contents are stored in the cache entry and restored on a hit (relative paths resolve against `-dir`) |
| `-junit` | string | — | JUnit XML file to read per-test results from after the run (relative paths resolve against `-dir`). `go test -json` output is also understood |
| `-quarantine` | bool | false | Exit 0 when the only failing tests are quarantined and the test evidence is complete (`.localci/quarantine.yaml`) |
| `-error-json` | bool | false | On failure, emit one final structured error line (`localci-error: {json}`) to stderr; exit codes unchanged |

Image selection order: `-image`, the CI fingerprint's runner
image, the repo Dockerfile, the job's `runs-on` label, then
`ubuntu:24.04`. No host env vars are passed unless named with
`-env`. A non-Linux fingerprint is refused with a clear error
(`run` needs a Linux Docker host; on Windows use Docker
Desktop/WSL).

Security notes (labelled limits):

- The repo is mounted **read-write** at `/work` in local runs:
  the command can modify your working tree, including
  `.localci/` state. There is no state isolation between the
  container and the host checkout — only run commands you would
  run locally. (Hardened fix-verification runs use the same
  mount with network/capability limits; the warning is printed
  on every local run.)
- Workflow/service env can never control the Docker client:
  `DOCKER_*`, `BUILDKIT_*`, `COMPOSE_*`, `PATH`, `HOME` and
  similar client-control names from workflow/service env are
  stripped before reaching the client (only your own shell env
  may set them) and are not passed into containers.
- Service containers are reused only when their full spec
  (image, env, ports, health) matches the `localci.spec-hash`
  label recorded at start. A same-name container with a
  different spec (or no label) is refused with the
  `docker rm -f` command to stop it — never silently reused,
  never killed implicitly.
- Matrix values are substituted into workflow `run:` scripts
  verbatim, exactly as GitHub Actions does: a matrix value
  containing shell metacharacters is shell code in that step.
  LocalCI does not quote or reject them (quoting would break
  legitimate shell fragments in matrix values) — treat workflow
  files as code, because they are.

Every real (non-dry-run) run is recorded in
`.localci/history.jsonl` against the fingerprint it ran under —
that record powers `flaky` and `replay`. The cache key is
`hex(sha256(compact_json{fingerprint_hash, job, command, script,
image, inputs, env_hashes, services}))` where `env_hashes` are
`NAME=sha256(value)` pairs (values hashed, never stored) and
`inputs` is the working tree the job reads — every tracked and
untracked non-ignored file, content-hashed (`.localci/` state
excluded), plus any `-cache-inputs` globs. Full semantics:
[HERMETIC.md](HERMETIC.md).

Exit codes: the container command's exit code; `2` for
usage/infra errors before the command runs. With `-quarantine`,
exit `0` when only quarantined tests fail **and** the test
evidence is complete (build failures and panics are never
quarantined away).

## `localci cache list` / `localci cache prune`

```text
localci cache list [--dir DIR]
localci cache prune [--older-than 30d] [--dir DIR]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-dir` | string | `.` | Repo directory |
| `-cache-dir` | string | `<dir>/.localci/cache` | Cache directory (relative paths resolve against `-dir`) |
| `-older-than` | string | `30d` | Prune entries older than this age (e.g. `30d`, `2w`, `12h`; `0` prunes all entries; corrupt entries are always pruned). Accepted by both subcommands; only `prune` acts on it |

`list` prints key, job, exit code, duration, age and size per
entry; corrupt entries are shown (and marked) rather than
hidden. Exit codes: `0` success, `2` error (including an
unknown subcommand).

## `localci flaky`

Report tests/jobs that passed **and** failed under the same
fingerprint + commit + image + command + env + tree (proven
flaky, not merely "failed once"), plus quarantined entries that
are now stable-passing.

```text
localci flaky [--runs N] [--dir DIR] [--json]
localci flaky quarantine [--min-flips 2] [--dir DIR]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-dir` | string | `.` | Repo directory |
| `-runs` | int | `20` | Consider only the last N fresh runs of each job |
| `-json` | bool | false | Print the report as JSON |
| `-min-flips` | int | `2` | Quarantine entries need at least this many outcome flips within one group (same fingerprint + commit + image + command + env + tree) |

`flaky quarantine` writes `.localci/quarantine.yaml` for entries
at/above the flip threshold. Quarantine only excuses runs whose
test evidence is complete — a build failure is never
quarantined. Exit codes: `0` report printed (flakes found or
not), `2` error.

## `localci replay`

Re-run a failed job locally in a container matching its
recorded fingerprint (recorded image when available, else the
official runtime image at the recorded version; recorded
TZ/locale/services applied), then show the fingerprint diff it
compensates for.

```text
localci replay --last-failed [--dry-run] [--dir DIR]
localci replay --job JOB [--dry-run] [--dir DIR]
localci replay --fingerprint ci.json --job JOB [--dry-run] [-- <command...>]
localci replay --from-platform bundle.json [--step STEP] [--jobspec spec.json] [--dry-run] [--dir DIR]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-last-failed` | bool | false | Replay the most recent failed run from history |
| `-job` | string | — | Job name: replay its latest command under its failed run's environment. With `-fingerprint`, the fingerprint file supplies the environment |
| `-fingerprint` | string | — | CI fingerprint JSON to replay against |
| `-from-platform` | string | — | Platform replay bundle JSON (JobResult v1.2); `-` reads stdin |
| `-yes` | bool | false | Confirm executing a `-from-platform` bundle command (see below) |
| `-step` | string | first failed step | With `-from-platform`: step to replay |
| `-jobspec` | string | — | With `-from-platform`: JobSpec JSON supplying job name / step echoes for pre-v1.2 bundles |
| `-image` | string | — | Container image override |
| `-env` | value **(repeatable)** | — | Extra env var for the container: `NAME` or `NAME=VALUE` |
| `-dir` | string | `.` | Repo directory to mount at `/work` |
| `-dry-run` | bool | false | Print the docker command instead of running it |
| `-error-json` | bool | false | Structured error line on failure (as `run`) |

`--from-platform` replays a platform JobResult bundle:
`image_actual` is used verbatim (never replaced by a
runtime-derived tag), the first failed step runs by default,
and the transform fails closed — a bundle whose executed steps
do not carry exactly one command/script echo is rejected with
no partial records; replay never guesses the command it is
about to run. Bundle shape: [Platform bundle](#platform-bundle-jobresult-v12)
and [CONTRACTS.md](CONTRACTS.md#platform-bundle-replay-phase-1-since-v0140).
Bundles are **unauthenticated**: anyone can craft one whose
command does anything. Executing a bundle therefore requires
confirmation — `-yes`, `LOCALCI_REPLAY_YES=1`, or answering the
terminal prompt; non-terminal runs without `-yes`/env refuse
(exit 2). `-dry-run` previews without confirmation. History and
fingerprint replays (your own records) need no confirmation.

Exit codes: the replayed command's exit code; `2` for
usage/infra errors (including a rejected bundle).

## `localci review`

Review a diff before you push: deterministic rules + linters +
cross-file checks, then a model pass (Ollama/BYOK) with repo
context, evidence checks and verification. Exits `1` on findings
at/above `--fail-on` (default `warning`). Full guide:
[REVIEW.md](REVIEW.md).

```text
localci review [--staged] [--base REF] [--pr] [--json] [--fix]
               [--fail-on LEVEL] [--no-model] [--no-context] [--dir DIR]
localci review --eval DIR
localci review --dismiss ID
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-dir` | string | `.` | Repo directory |
| `-staged` | bool | false | Review staged changes only |
| `-base` | string | — | Review branch vs base ref (`git diff <base>...HEAD`) |
| `-pr` | bool | false | Post-PR mode: post inline review comments + walkthrough (CI only) |
| `-json` | bool | false | Print findings as JSON (schema 1.0 envelope — see [Findings JSON](#findings-json-schema-10)) |
| `-fix` | bool | false | Apply confirmed suggestions locally (evidence-checked) |
| `-verify` | bool | false | Verify suggested fixes (parse/build + affected tests in a container); with `-fix`, only verified fixes are applied |
| `-fail-on` | string | from config (`warning`) | Exit 1 on findings at/above: `critical`, `warning`, `info`, `never` |
| `-no-model` | bool | false | Deterministic layer only (rules + linters + cross-file), no model calls — fully offline |
| `-no-context` | bool | false | Disable repo index context + cross-file checks for this run |
| `-eval` | string | — | Run the eval harness over golden fixtures in DIR (precision/recall/F1 per case) |
| `-dismiss` | string | — | Dismiss a finding ID from the last review (adds a learning to `.localci/learnings.yaml`) |
| `-generalize` | bool | false | With `-dismiss`: generalise the learning to the whole category+path (default: this exact evidence only) |
| `-note` | string | — | Note stored with the `-dismiss` learning |

With no mode flag, `review` reviews working-tree changes
against `HEAD`, **including untracked new files** (non-ignored;
`.gitignore` is honoured) — a brand-new file is reviewed before
`git add`, and is marked `untracked` in the change summary
(text report, walkthrough, and the additive `untracked` field
in JSON `change_summary`). Untracked binaries surface in the
binary check. `--staged` and `--base` modes never include
untracked files. It takes **no positional arguments** —
`localci review .` is a usage error (exit 2) that points you
at `-dir`. On a clean tree it exits `0` and says there are no
reviewable changes (review is diff-based).

### How a review runs

1. **Change-set tiering.** The diff is classified
   **Trivial** (≤10 added lines, ≤20 files), **Lite** (≤100
   added lines, ≤20 files) or **Full** (anything larger, or any
   sensitive path — auth, payments, crypto, migrations, CI
   config). The tier is reported in the output (`tier` in the
   JSON envelope) and drives the walkthrough's effort estimate
   and change diagram (skipped on Trivial). Sensitive paths
   and migrations are never filtered out of the change set,
   and a diff that removes a conditional guard is escalated
   Trivial → Lite. The model pass runs at every risk tier;
   chunking and verification strictness follow the *model*
   tier.
2. **Deterministic layer** (ground truth, never second-guessed):
   the built-in [rule pack](#rule-catalogue), project linters
   found on `PATH` (`gofmt`, `staticcheck`, `golangci-lint`,
   `eslint`, `ruff` — findings only on added lines; missing
   tools are skipped silently), and cross-file checks powered
   by the repo index.
3. **Model layer.** Each chunk is reviewed by the configured
   provider with retrieved repo context (definitions, direct
   callers first, tests, similar code). A provider failure
   degrades per chunk; total unavailability falls back to
   deterministic-only and says so.
4. **Evidence validation.** Every model finding must cite code
   that actually exists — the cited snippet is matched against
   the real file (multi-line evidence supported). Findings
   whose evidence does not check out are discarded
   (`discarded_bad_evidence` in the JSON envelope).
5. **Adversarial verification (dual framing).** Surviving
   findings are verified twice — once asked to *refute*, once
   to *confirm* — and the verdicts combined. A deterministic
   refutation check then tests whether a rejection's stated
   reason is actually substantiated by the code (e.g. the guard
   the verifier claims exists really is present). On the small
   model tier, high-severity findings must survive verification
   twice.
6. **Judge pass.** Dedupe (including cross-line duplicates),
   confidence thresholds, the small-model severity cap
   (model-only criticals become warnings on the small tier;
   deterministic findings are never capped), and learnings
   suppression.
7. **Fix verification** (with `-verify`, or `verify_fixes` in PR
   mode): suggested fixes are checked by parse/build/vet, plus
   affected tests in a fingerprint-matched container where a
   test command is known. Without Docker, fixes are still
   offered, marked unverified; one-click fixes on sensitive
   paths are withheld until verification passes.

### Model tiers

The tier decides chunk sizes, verification strictness and
severity caps. Set it with `tier:` in config or
`LOCALCI_REVIEW_TIER`; unset, the default `qwen2.5-coder`
(7B class) is `small` and any other model defaults to `mid`.

| Tier | Models | Expected review level |
|---|---|---|
| `small` | 7B–8B local (e.g. `qwen2.5-coder:7b`) | **Medium** — obvious bugs, missing error handling; deterministic layer carries more weight; model-only criticals capped at warning |
| `mid` | 14B–32B local (e.g. `qwen2.5-coder:32b`) | **Good** — most everyday findings |
| `frontier` | BYOK cloud (Claude/GPT-class, your key) | **Deep** — best subtle-issue recall |
| `routed` | local fast pass + frontier on high-risk files | **Deep where it matters** (requires a frontier provider) |

### Providers

Default: Ollama at `http://localhost:11434/v1`, model
`qwen2.5-coder`. Any OpenAI-compatible endpoint works. The
`api` setting selects the wire protocol: `openai`
(`/chat/completions`), `ollama` (native `/api/chat` — the only
Ollama surface that honours `num_ctx`), or `auto` (loopback
`:11434` → Ollama, else OpenAI-compatible). Ollama's `/v1`
endpoint ignores `num_ctx` and silently truncates prompts to
its server default, so LocalCI talks to the native API for
Ollama endpoints. `num_ctx` defaults by tier (small 8192, mid
16384).

API keys are **never read from the config file** — config names
the env var (`api_key_env`, default `LOCALCI_REVIEW_API_KEY`)
so configs stay committable. Repo config may name **only**
`LOCALCI_REVIEW_API_KEY` or `LOCALCI_REVIEW_FRONTIER_API_KEY`
(allowlist — a denylist is bypassable by naming any other
secret in the environment, e.g. `OPENAI_API_KEY`); any other
name is refused with a warning and the default is used. A
custom variable name is an operator choice, made outside the
repo: `LOCALCI_REVIEW_API_KEY_ENV` /
`LOCALCI_REVIEW_FRONTIER_API_KEY_ENV`, or the serve config's
`provider.api_key_env`. Provider URLs must be https
except loopback, with no userinfo/query/fragment; requests go
through an SSRF-safe client (private/link-local destinations
blocked unless `LOCALCI_REVIEW_ALLOW_PRIVATE=1`). Prompts are
secret-redacted before they leave the machine.

### PR mode (`-pr`)

For CI: posts inline review comments plus a walkthrough
comment (changes table, Mermaid diagram from the symbol graph,
findings grouped by severity with one-click suggestion blocks —
GitHub ```` ```suggestion ````, GitLab
```` ```suggestion:-N+0 ````), pre-merge checks, and a real
review state. Re-reviews are incremental: findings already
posted are not re-posted, and resolved findings are reported.

- **Review states:** `REQUEST_CHANGES` on criticals (or
  findings at/above `request_changes_on`) or failed required
  checks; `COMMENT` otherwise; `APPROVE` only when
  `approve_when_clean: true` is explicitly set and there are
  zero findings with all checks passing. LocalCI never
  auto-approves on model output alone.
- **Pre-merge checks:** `title` (regex, when configured),
  `description` (required by default), `changelog` (skipped
  when the changelog file does not exist), `todo` (no new
  TODO/FIXME), `tests` (changed exported symbols should have
  test changes), `binary` (warn on added binary files).
  Default required set: title, description, changelog, todo.
- **Trust:** config and learnings are loaded from the **base
  ref**, never the PR head — a PR cannot weaken its own review
  gate. Gate-config changes in the PR are noted and take effect
  only after merge. GitHub: `GITHUB_TOKEN` (or the Action's
  token); GitLab: `LOCALCI_GITLAB_TOKEN` (a project access
  token with `api` scope — `CI_JOB_TOKEN` cannot post MR notes,
  verified live 2026-12-02). Use a **dedicated bot/project
  token**: with a personal token whose identity equals the PR/MR
  author, walkthrough state (dismissals, processed commands,
  incremental base) could be forged by the author, so LocalCI
  ignores prior state and warns in that case (full re-review
  every run). The same applies when the token identity cannot
  be resolved.
- **`@localci` commands** (PR/MR comments, author-only, fail
  closed when the author is unknown):
  `@localci review` (full re-review), `@localci explain <id>`,
  `@localci fix <id>` (post/refresh the one-click suggestion),
  `@localci dismiss <id> [note]` (add a learning, resolve the
  thread), `@localci docstring` (serve mode: doc-comment
  suggestions). Prose or code quoting a command never triggers
  it — the command must start the line.

### Eval mode (`-eval DIR`)

Scores the reviewer on golden fixtures (per-case
precision/recall/F1, then an aggregate). The shipped fixtures
live in `internal/review/testdata/eval`. Fixture numbers are
pipeline checks with seeded issues and a fake provider — not a
real-world accuracy claim, and the output says so.

Exit codes: `0` no findings at/above `-fail-on`; `1` findings
at/above the gate; `2` usage/IO error (including positional
arguments). `-eval` exits `0` when the harness runs.

## `localci index`

Build/refresh the local repo index (`.localci/index/`) used for
review context and cross-file checks. Refresh is incremental
(content-hash based) and also happens automatically on
`review`.

```text
localci index [--status] [--rebuild] [--dir DIR]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-dir` | string | `.` | Repo directory |
| `-status` | bool | false | Report index state without rebuilding |
| `-rebuild` | bool | false | Force a full rebuild (ignore the existing index) |

The index (format v4) extracts symbols, references and imports
for Go, JavaScript/TypeScript, Python and Rust (including Rust
trait declarations and impls). Resolution is **name-based, not
full type checking**: two same-named symbols in different
packages can be conflated — stated plainly because cross-file
findings inherit that limit. Retrieval is lexical (BM25) by
default, with optional embeddings blending via the provider's
`/embeddings` endpoint (`embeddings_model`). Exit codes: `0`
success, `2` error.

## `localci serve`

Always-on review service: GitLab webhooks trigger automatic MR
reviews + `@localci` commands with no per-repo CI config.
GitHub webhook support is implemented behind
`github.enabled` in the config. Full guide:
[SERVE.md](SERVE.md).

```text
localci serve --config serve.yaml [--check]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-config` | string | — (required) | Serve config file (YAML) |
| `-check` | bool | false | Validate config, token and provider, then exit (`0` valid, `2` invalid) |

Per MR the service clones/fetches the project, keeps a warm
repo index, runs the same review pipeline as `-pr` mode
(including incremental re-review and `@localci` commands), and
adds service-side learnings and linked-issue context. Provider
modes: `none` (deterministic rules + linters + cross-file +
context, no model — the mode Ciago's own deployment runs),
`service` (one operator model reviews every project), `repo`
(each repo's base-ref `.localci/review.yaml` provider).
Config keys: [Serve config](#serve-config--serveyaml).

## Contract commands

Three commands expose LocalCI internals as versioned JSON for
other programs (all payloads carry `schema_version: "1.0"`).
Full contract: [CONTRACTS.md](CONTRACTS.md).

### `localci fingerprint hash`

Print the fingerprint's canonical hash + canonical JSON. Reads
stdin without FILE.

```text
localci fingerprint hash [--fingerprint FILE] [FILE]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-fingerprint` | string | positional FILE, else stdin | Fingerprint JSON file |

The hash is `sha256(canonical_json)`; canonicalisation excludes
`captured_at`, `git_commit`, `cpu_count`, `memory_mb`,
`env_values`, `lockfile_packages` and `format_version`, so two
captures of the same environment hash identically across time,
hardware and commits. Output:
`{"schema_version":"1.0","fingerprint_hash":"…","canonical_json":"…"}`.

### `localci cache-inputs`

Print the cache input set (path → content hash) exactly as
`run --cache` collects it.

```text
localci cache-inputs [--dir DIR] [--workflow FILE] [--cache-inputs GLOB ...]
```

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `-dir` | string | `.` | Repo directory whose inputs are collected |
| `-workflow` | string | — | Workflow file (fallback input source outside git) |
| `-cache-inputs` | value **(repeatable)** | — | Glob of extra files (relative to `-dir`, `**` supported) |

Output: `{"schema_version":"1.0","inputs":{path:hash,…},
"tree_hash":"…","git":bool,"dirty":bool,"warnings":[…]}`.
Outside a git repository the tree cannot be enumerated the same
way — the `git`/`warnings` fields say so rather than guessing.

### `localci cache-key`

Read a JSON cache-key request on stdin; print the cache key,
env hashes and key material. No flags.

Request (any of `fingerprint_hash`, or `fingerprint` to hash):

```json
{
  "fingerprint_hash": "<hex sha256>",
  "job": "test",
  "command": ["go", "test", "./..."],
  "script": false,
  "image": "golang:1.23",
  "inputs": {"main.go": "<hex sha256>"},
  "env_assignments": ["CGO_ENABLED=0"],
  "services": ["postgres:16"]
}
```

`inputs` may instead be collected with
`"collect": {"dir": ".", "workflow": "…", "globs": ["…"]}`.
Response: `{"schema_version":"1.0","cache_key":"…",
"fingerprint_hash":"…","env_hashes":["NAME=sha256(value)",…],
"env_hash":"…","key_material_json":"…"}`. A request with
neither `fingerprint_hash` nor `fingerprint` exits `2`.
Byte-compatibility is pinned by golden vectors in
`internal/hermetic/testdata/`.

---

## Configuration

### Review config — `.localci/review.yaml`

Loaded by `localci review` (local mode: from the working tree;
PR mode: from the base ref only). Unknown keys are an error
(strict decoding). Environment overrides win over the file.
Defaults shown are the zero-config values (local Ollama).

```yaml
provider:
  base_url: http://localhost:11434/v1   # model endpoint
  model: qwen2.5-coder                  # model name
  api: auto                             # auto | openai | ollama
  num_ctx: 0                            # Ollama context window; 0 = tier default
  api_key_env: LOCALCI_REVIEW_API_KEY   # env var holding the key (never the key itself)
  embeddings_model: ""                  # set to enable semantic retrieval
frontier:                               # optional second provider (routed tier / escalation)
  base_url: https://api.example.com/v1
  model: frontier-model
tier: small                             # small | mid | frontier | routed
fail_on: warning                        # critical | warning | info | never
min_confidence: 0.5                     # findings below this confidence are dropped
include: ["**/*.go"]                    # optional path globs to review
exclude: ["vendor/**"]                  # path globs to skip
instructions:                           # per-path review instructions
  - path: "api/**"
    text: "Check auth on every handler."
no_model: false                         # deterministic layer only
context:
  enabled: true                         # repo index context + cross-file checks
  max_snippets: 5                       # similar-code snippets per chunk
  token_budget: 2000                    # approx. context token budget per chunk
checks:
  title_regex: ""                       # PR/MR title must match, when set
  require_description: true             # PR/MR body required (PR mode)
  changelog_path: CHANGELOG.md          # skipped when the file does not exist
  no_todo: true                         # no TODO/FIXME added in the diff
  test_coverage: true                   # changed exported symbols should have test changes
  binary_files: true                    # warn on added binary files
  required: [title, description, changelog, todo]  # failures that request changes
approve_when_clean: false               # allow APPROVE when clean (opt-in only)
request_changes_on: critical            # critical | warning | never
verify_fixes: false                     # run fix verification automatically in PR mode
```

| Key | Default | Notes |
|---|---|---|
| `provider.base_url` | `http://localhost:11434/v1` | https required except loopback; no userinfo/query/fragment. The API key is sent only to loopback endpoints or operator-chosen URLs (`LOCALCI_REVIEW_BASE_URL` / serve config) — a non-loopback `base_url` from repo config alone never receives the key |
| `provider.model` | `qwen2.5-coder` | — |
| `provider.api` | `auto` | `auto` = loopback `:11434` → Ollama native API, else OpenAI-compatible |
| `provider.num_ctx` | `0` (tier default: small 8192, mid 16384) | Max 262144 |
| `provider.api_key_env` | `LOCALCI_REVIEW_API_KEY` | Repo config may name only `LOCALCI_REVIEW_API_KEY` / `LOCALCI_REVIEW_FRONTIER_API_KEY`; custom names via operator env/serve config |
| `provider.embeddings_model` | `""` (lexical-only) | Enables BM25 + vector retrieval blending |
| `frontier.*` | — | Same shape as `provider`; `base_url` required when present; model defaults to `provider.model` |
| `tier` | `small` for the default model, else `mid` | `routed` requires a frontier provider |
| `fail_on` | `warning` | Gate for exit code 1 and PR-mode gating |
| `min_confidence` | `0.5` | — |
| `include` / `exclude` | — | Path globs |
| `instructions[].path` / `.text` | — | Per-path model instructions |
| `no_model` | `false` | Same as `--no-model` |
| `context.enabled` | `true` | Same switch as `--no-context` (inverted) |
| `context.max_snippets` | `5` | — |
| `context.token_budget` | `2000` | — |
| `checks.title_regex` | `""` (check skipped) | — |
| `checks.require_description` | `true` (PR mode) | — |
| `checks.changelog_path` | `CHANGELOG.md` | Check skipped when the file is absent |
| `checks.no_todo` | `true` | — |
| `checks.test_coverage` | `true` | — |
| `checks.binary_files` | `true` | — |
| `checks.required` | `[title, description, changelog, todo]` | Subset of `title, description, changelog, todo, tests, binary` |
| `approve_when_clean` | `false` | Never auto-approves unless explicitly opted in |
| `request_changes_on` | `critical` | `critical` \| `warning` \| `never` |
| `verify_fixes` | `false` | PR-mode fix verification |

Config files are capped at 256 KiB. A corrupt learnings file
never kills a review (warns and continues); a corrupt review
config is an error.

### Learnings — `.localci/learnings.yaml`

Dismissed findings stay dismissed. Written by
`localci review --dismiss <id>` and `@localci dismiss`; commit
it to share with your team. In PR mode it is read from the base
ref (a PR cannot dismiss its own findings).

```yaml
dismissed:
  - category: race            # finding category
    path: "internal/cache/**" # glob; empty = everywhere
    note: "guarded by caller" # optional
    evidence_hash: "9f2c…"    # primary suppression key (exact evidence)
    generalize: false         # true = whole category+path
```

Suppression is evidence-first: a learning suppresses the exact
evidence it was recorded for; `generalize: true` widens it to
the category within the path glob. Suppression guards still
apply (a learning cannot silence a confirmed critical secret).

### Quarantine — `.localci/quarantine.yaml`

Written by `localci flaky quarantine`, read by
`localci run --quarantine`.

```yaml
- name: TestFlakyThing
  package: example.com/pkg   # optional
  kind: test                 # only "test" entries are honoured
  flips: 3                   # outcome flips that earned the quarantine
  first_seen: "2026-12-10T00:00:00Z"
```

### Serve config — `serve.yaml`

See [SERVE.md](SERVE.md) and `examples/serve.yaml`. Secrets
come from the environment (named by `*_env` fields); literal
secrets in the file produce warnings, never echoes. Strict
decoding; 256 KiB cap.

| Key | Default | Notes |
|---|---|---|
| `listen` | `127.0.0.1:4100` | `LOCALCI_SERVE_LISTEN` overrides |
| `public_url` | — | Informational (docs/logs) |
| `state_dir` | `./localci-state` | `LOCALCI_SERVE_STATE_DIR` overrides |
| `webhook_secret_env` | `LOCALCI_WEBHOOK_SECRET` | Env var holding the GitLab webhook secret |
| `webhook_secret` | — | Literal secret (discouraged; warns) |
| `gitlab.api_base` | `https://gitlab.com/api/v4` | https required except loopback |
| `gitlab.web_base` | `https://gitlab.com` | — |
| `gitlab.token_env` | `LOCALCI_GITLAB_TOKEN` | `api`-scope project/group token |
| `github.enabled` | `false` | Enables GitHub webhook handling |
| `github.api_base` | `https://api.github.com` | — |
| `github.token_env` | `LOCALCI_GITHUB_TOKEN` | — |
| `github.webhook_secret_env` | `LOCALCI_GITHUB_WEBHOOK_SECRET` | — |
| `projects[].path` | — (required) | `group/project` (subgroups allowed) |
| `projects[].clone_url` | derived from path | Override clone URL |
| `provider.mode` | — | `none` \| `service` \| `repo` |
| `provider.base_url` / `.model` / `.tier` / `.api_key_env` / `.embeddings_model` | — | `service` mode operator model (same URL/key rules as review config) |
| `concurrency` | `2` | Global review job cap |
| `review_timeout` | — | Per-review timeout (e.g. `10m`) |
| `docstrings` | — | Enable `@localci docstring` suggestions |
| `verify_fixes` | `false` | Verify suggested fixes before posting one-click blocks |

## Environment variables

Variables LocalCI reads. `LOCALCI_REVIEW_*` overrides win over
`.localci/review.yaml`.

| Variable | Used by | Meaning |
|---|---|---|
| `LOCALCI_REVIEW_BASE_URL` | review | Provider base URL |
| `LOCALCI_REVIEW_MODEL` | review | Provider model |
| `LOCALCI_REVIEW_API` | review | `auto` \| `openai` \| `ollama` |
| `LOCALCI_REVIEW_TIER` | review | `small` \| `mid` \| `frontier` \| `routed` |
| `LOCALCI_REVIEW_NUM_CTX` | review | Ollama context window (non-negative integer) |
| `LOCALCI_REVIEW_API_KEY` | review | Default provider API key (via `api_key_env`) |
| `LOCALCI_REVIEW_EMBEDDINGS_MODEL` | review | Embeddings model for semantic retrieval |
| `LOCALCI_REVIEW_FRONTIER_BASE_URL` | review | Frontier provider base URL (introduces a frontier provider by env alone) |
| `LOCALCI_REVIEW_FRONTIER_MODEL` | review | Frontier model |
| `LOCALCI_REVIEW_FRONTIER_API_KEY` | review | Frontier API key (direct value; never read from YAML) |
| `LOCALCI_REVIEW_ALLOW_PRIVATE` | review | `1` allows private/link-local model endpoints (default: blocked, SSRF guard) |
| `LOCALCI_REVIEW_DEBUG` | review | `1` enables provider debug logging |
| `LOCALCI_ERROR_JSON` | run, replay | `1` = `--error-json` |
| `LOCALCI_GITLAB_TOKEN` | review `-pr`, serve | GitLab `api`-scope token for MR notes/reviews |
| `LOCALCI_GITHUB_API` | review `-pr` | GitHub API base override (e.g. GHES) |
| `LOCALCI_GITHUB_TOKEN` | serve | GitHub token (default name for `github.token_env`) |
| `LOCALCI_WEBHOOK_SECRET` | serve | GitLab webhook secret (default name) |
| `LOCALCI_GITHUB_WEBHOOK_SECRET` | serve | GitHub webhook secret (default name) |
| `LOCALCI_SERVE_LISTEN` | serve | Listen address override |
| `LOCALCI_SERVE_STATE_DIR` | serve | State directory override |

CI variables read (not set by you): `GITHUB_ACTIONS`,
`GITHUB_BASE_REF`, `GITHUB_EVENT_PATH`, `GITHUB_REF`,
`GITHUB_REPOSITORY`, `GITHUB_SERVER_URL`, `GITHUB_TOKEN`,
`CI_API_V4_URL`, `CI_PROJECT_ID`, `CI_PROJECT_URL`,
`CI_MERGE_REQUEST_IID`, `CI_MERGE_REQUEST_DIFF_BASE_SHA` — used
to locate the PR/MR, its base ref and its API.

## Files LocalCI writes

| Path | Written by | Contents |
|---|---|---|
| `.localci/history.jsonl` | `run` (real runs) | One record per run: job, command, fingerprint hash, image, exit code, per-test results |
| `.localci/cache/` | `run --cache` | Cached job outcomes keyed by cache key (+ optional artifacts) |
| `.localci/quarantine.yaml` | `flaky quarantine` | Quarantined tests |
| `.localci/index/index.json` | `index`, `review` | Repo symbol/reference index (format v4) |
| `.localci/last-review.json` | `review` | Last review's findings envelope (schema 1.0); `--dismiss` reads it |
| `.localci/learnings.yaml` | `review --dismiss`, `@localci dismiss` | Dismissal learnings |
| `.localci/fixcache/` | `review --verify` | Cached fix-verification results (keyed by finding ID + content) |
| `.localci/review.yaml` | you | Review configuration |
| `.localci/local.json` | you (`capture -o`) | Committed baseline fingerprint for CI diffing |
| serve state dir | `serve` | Clones, warm indexes, review state, service learnings |

`.localci/` state is excluded from cache inputs, so cache
writes never bust their own key.

## JSON outputs

### Fingerprint JSON

Emitted by `capture`; consumed by `diff`, `run -fingerprint`,
`replay`, `fingerprint hash`, `cache-key`. `format_version: 1`,
additive-only (new fields may appear; existing fields keep
their meaning). Fields a capture could not probe are omitted
rather than guessed (pre-format fingerprints without
`format_version` still load).

| Field | Type | Meaning |
|---|---|---|
| `format_version` | int | Fingerprint format version (1) |
| `captured_at` | RFC 3339 time | When the capture ran (excluded from the hash) |
| `git_commit` | string | HEAD commit of the captured repo (excluded from the hash) |
| `os` / `arch` | string | GOOS/GOARCH-style platform (`linux`, `amd64`, …) |
| `os_release` | string | OS release detail (`ubuntu 24.04`, …) |
| `timezone` | string | Resolved IANA zone (`TZ` env → `/etc/localtime` link → UTC offset; never Go's `Local` placeholder) |
| `locale` | string | Locale |
| `runtimes` | map name→version | Go, Node, Python, Rust, Java, Ruby, .NET, Bun, Deno — probed from the binary on PATH (Go from `go version`, not LocalCI's build toolchain) |
| `tools` | map name→version | CI tools when present: git, docker, make, gcc, curl |
| `env_names` | string[] | Env var **names** present |
| `env_values` | map name→value | Values for `-include-values` vars only |
| `lockfiles` | map path→hash | Lockfile content hashes (package-lock, yarn, pnpm, Cargo, poetry, Gemfile, composer, go.sum, Pipfile) |
| `lockfile_packages` | map path→(pkg→version) | Per-package versions, so diffs can say `react 18.2.0 → 18.3.0` |
| `services` | map name→image | Services from the workflow (`postgres:16`) |
| `container_image` | string | Dockerfile base image, when a Dockerfile exists |
| `runner_image` | string | CI runner image, when detectable |
| `case_sensitive` | bool | Filesystem case-sensitivity (probed) |
| `line_endings` | string | Dominant line endings |
| `executable_files` / `symlinks` | int | Counts in the tree |
| `cpu_count` / `memory_mb` | int | Hardware (info severity in diffs; excluded from the hash) |

### Diff JSON (unversioned)

`diff --json` emits an array of difference objects:
`{"field","a","b","detail","severity","fix","hidden"}`.
This shape is **not contracted** — do not build on it (see
[CONTRACTS.md](CONTRACTS.md#not-contracted)). `--sarif` emits
SARIF 2.1.0 with opted-in env values redacted.

### Findings JSON (schema 1.0)

`review --json` and `.localci/last-review.json` emit the
findings envelope pinned by
[findings-schema-1.0.json](findings-schema-1.0.json) (the schema
file is normative; this section is a map, not a copy).
Top-level keys: `schema_version` (`"1.0"`), `findings`,
`suppressed_by_learnings`, `discarded_bad_evidence`,
`rejected_by_verifier`, `tier` (`trivial` \| `lite` \| `full`),
`files_reviewed`, and optionally `files_skipped`, `summary`,
`escalation_hint`, `head_sha`, `context_used`,
`context_snippets`, `change_summary`, `diagram` (Mermaid),
`effort_minutes`, `attention`, `checks`, `review_state`
(`COMMENT` \| `REQUEST_CHANGES` \| `APPROVE`), `total_added`,
`total_removed`, `resolved_findings`, `skipped_long_lines`,
`model_unavailable`.

Each finding: `id` (stable 12-hex hash of file + category +
normalised evidence + enclosing symbol — line number excluded,
so IDs survive line shifts), `file`, `line`, `end_line`,
`severity` (`critical` \| `warning` \| `info`), `confidence`
(0–1), `category` (one of `hardcoded-secret`, `sql-injection`,
`xss`, `nil-deref`, `ignored-error`, `race`, `logic`,
`resource-leak`, `api-misuse`, `cross-file`, `parse-error`,
`security-removal`, `other`), `title`, `evidence`
(secret-redacted at construction), `suggestion`, `source`
(`rule:<id>`, `linter:<name>` or `model`), `state`
(`confirmed` \| `needs_validation` \| `rejected`),
`missing_fact`, `context_only` (anchored outside the diff —
never posted inline), `suggestion_ready`, `fix_verified`,
`fix_note`, `symbol`. Consumers display and aggregate findings;
they never upgrade severity or verification state, and nothing
auto-approves on model output alone.

### Platform bundle (JobResult v1.2)

`replay --from-platform` consumes a bundle
`{bundle_version: "1.0", job_result, fingerprint}` produced by
the LocalCI platform. The JobResult envelope carries the job
name, status, per-step records (each executed step with
exactly one command/script echo and its exit code), the
actually-used image (`image_actual`), started services,
per-test results and the run fingerprint. When the bundle
fingerprint is present it must hash identically to the
JobResult fingerprint. The bundle is transformed into history
records per the normative transform in
[CONTRACTS.md](CONTRACTS.md#platform-bundle-replay-phase-1-since-v0140);
a bundle that fails the echo rule is rejected whole (exit 2) —
replay never guesses a command.

## Rule catalogue

Deterministic findings carry `source: "rule:<id>"`, confidence
0.9, state `confirmed`, and evidence redacted at construction.
Rules fire on the diff (added lines, or removed lines for the
removal rules); when a rule is unsure, it does not fire —
precision over recall. The pack is adapted from the rule
classes in Alibaba's OpenCodeReview (null-pointer,
thread-safety, XSS, SQL injection) plus secrets and
error-handling classes.

### Built-in pack (`internal/review/rules.go`, `m2_rules.go`)

| Rule ID | Severity | Category | Fires when | Example trigger |
|---|---|---|---|---|
| `secrets/hardcoded-secret` | critical | hardcoded-secret | A credential-shaped literal is assigned in added code (evidence stored redacted). Precision boundary (v0.17.0): evidently-dummy values (known dummy words, `password123`-shaped, single dictionary words, repeats/sequences) in test/fixture paths and prose in docstrings/block comments do not fire; real-format (AKIA/`ghp_`/private-key) or high-entropy values fire everywhere; a trivial value in production code fires at warning. The same literal value repeated in one file is one finding titled with its occurrence count and lines; distinct values stay distinct findings | `apiKey := "..."` |
| `sql-injection/string-built-query` | critical | sql-injection | A SQL query is built by string concatenation/format and executed | `fmt.Sprintf("SELECT … WHERE id = %s", id)` passed to `QueryRow` |
| `xss/unescaped-html` | warning | xss | Unescaped HTML insertion | `el.innerHTML = "<b>" + name + "</b>"` |
| `nil-deref/unsafe-type-assertion` | warning | nil-deref | Go type assertion without the ok check | `s := v.(string)` |
| `nil-deref/map-index-deref` | warning | nil-deref | Pointer from a Go map lookup dereferenced without an ok/nil check | `u := users[id]; return u.Name` |
| `error-handling/ignored-error` | warning | ignored-error | A Go error return is discarded (`_ =`, blanked multi-return, unchecked call). A bare `x.Close()` does not fire when the file declares a no-return `Close()` and no error-returning `Close` (v0.17.0); known error-returning receivers (`f`, `conn`, `resp`, ...) always fire | `_ = os.WriteFile(path, data, 0o644)` |
| `error-handling/empty-catch` | warning | ignored-error | Empty catch/except block swallows errors | `catch (e) {}` / `except: pass` |
| `race/shared-mutable-state` | warning | race | Package-level mutable state mutated without synchronisation (Go) | `var store = map[string]string{}` written in a handler |
| `go/parse-error` | warning | parse-error | A changed Go file does not parse | syntax error in an added `.go` file |
| `removal/security-relevant-removed` | warning | security-removal | Security-relevant code (auth checks, guards, validation, error handling, Close/defer) is deleted in the diff **and verified gone at HEAD** (v0.17.0): no fire when the line, its call substance, or an err-check pattern survives within ±20 lines of the removal point or appears in the changeset's added lines (moved/reformatted); resource-cleanup removals in test files never fire. Presence far from the removal point does not suppress a partial removal | an `if !authorized { return ... }` block removed |
| `logic/division-guard-removed` | warning | logic | A zero-guard before a division/modulo is removed | `if count == 0 { return 0 }` deleted above `total / count` |
| `compose/port-exposure-dev-bypass` | critical | other | A compose service publishes a port on all interfaces (short/long syntax, wildcard or non-loopback host IP, ranges, `network_mode: host`) **while** a dev/auth-bypass flag is enabled in the same file; the diff must touch the port or flag line; anchored at the port line with the flag named | `ports: ["8080:8080"]` + `DEV_IDENTITY: "true"` |
| `http/unbounded-request-body` | warning | resource-leak | An HTTP body is read into memory with no size limit — Go `io.ReadAll` on `.Body` (AST-level; `http.MaxBytesReader`/`io.LimitReader` suppress, including removal of an existing bound), Rust `to_bytes`/`collect`/`read_to_end`, Python `get_data`/`body()`/`read()`, JS `getRawBody`, `limit: Infinity`, unguarded data-event accumulation. Plain `express.json()` stays silent (100kb default bound) | `data, err := io.ReadAll(r.Body)` |

Bypass-flag names for the compose rule are segment-aware
(`DEV_IDENTITY`, `AUTH_BYPASS`, `DISABLE_AUTH`, …);
`DEV_MODE`/`DEBUG` alone do not count, loopback binds
(`127.0.0.1:8080:8080`) do not fire, and interpolated values
are not guessed at.

### Cross-file rules (`internal/review/crossfile.go`)

Powered by the repo index; disabled by `--no-context`.
Findings anchored outside the diff are `context_only` (shown in
reports/walkthrough, never posted inline).

| Rule ID | Severity | Category | Fires when |
|---|---|---|---|
| `cross-file/signature-change` | warning | cross-file/signature-change | An exported Go/Rust signature changed and callers were not updated (Rust: trait methods and trait-in-scope callers included) |
| `cross-file/removed-symbol` | warning | cross-file | A symbol was removed but is still referenced elsewhere |
| `cross-file/missing-test-update` | warning | cross-file/missing-test-update | Exported API changed (signature delta) but the associated test file was not updated |

### Docstring suggestions (`internal/review/docstring.go`)

| Rule ID | Severity | Category | Fires when |
|---|---|---|---|
| `docs/docstring` | info | docs/docstring | An exported symbol changed in the diff has no doc comment; the finding carries a rendered doc-comment suggestion (template, or model-written under `serve` / `@localci docstring`) |

### Linters

Project linters found on `PATH` run over changed files and
report as deterministic findings with `source: "linter:<name>"`,
filtered to added lines (file-level findings exempt): `gofmt`,
`staticcheck`, `golangci-lint` (Go), `eslint` (JS/TS), `ruff`
(Python). They run with a scrubbed environment (no CI tokens),
a timeout, and `--` before file lists; diff paths starting
with `-` are refused outright.

### Pre-merge checks (PR mode)

Not findings — gate checks reported in `checks[]`:
`title`, `description`, `changelog`, `todo`, `tests`,
`binary` (see [PR mode](#pr-mode--pr)).

## See also

- [README](../README.md) — product overview and quick start
- [REVIEW.md](REVIEW.md) — review setup, PR-mode tokens, eval
- [REVIEW_PRACTICES.md](REVIEW_PRACTICES.md) — design practices
- [HERMETIC.md](HERMETIC.md) — cache/flaky/replay semantics
- [RUN.md](RUN.md) — running steps locally
- [ACTION.md](ACTION.md) — GitHub Action
- [GITLAB.md](GITLAB.md) — GitLab CI
- [SERVE.md](SERVE.md) — serve deployment and security model
- [CONTRACTS.md](CONTRACTS.md) — versioned binary contracts
- [DEMO.md](DEMO.md) — guided demo
