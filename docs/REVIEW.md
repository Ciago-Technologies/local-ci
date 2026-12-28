# LocalCI Review — auto code review, before you push

`localci review` reviews your diff on your laptop, before the push —
and the same engine posts inline review comments on PRs/MRs in CI.
It combines three layers:

1. **Deterministic layer (ground truth).** Your project's own linters
   (golangci-lint, staticcheck, gofmt, eslint, ruff — when present)
   plus a built-in rule pack: SQL injection, XSS, hardcoded secrets
   (expanded formats: AWS keys, `sk-`/`sk-ant-` API keys, Slack
   tokens, private-key headers, credential assignments), nil-deref
   patterns, ignored errors, empty catch blocks, shared mutable
   state without synchronisation, security-relevant removals
   (deleted auth checks, validation, error handling, defers) —
   and cross-file checks (changed signatures with stale callers,
   removed symbols still referenced, exported API changes without
   test updates) powered by the repo index. Deterministic findings
   cite real lines and cannot invent code, though rules can still
   false-positive on code that only looks like the pattern.
2. **Model layer.** An OpenAI-compatible model (local Ollama/LM
   Studio/vLLM, or your own cloud key) reviews each changed file in
   bounded chunks (function-bounded for Go, line windows
   elsewhere; removed lines get their own removal-review chunks),
   with retrieved repository context (definitions, callers, tests,
   similar code) alongside the diff, and returns structured
   findings. Every finding must cite the exact line and code —
   evidence must match the cited line (≥60% normalised token
   overlap; context citations are checked against the index), or
   the finding is discarded automatically.
3. **Adversarial verification + judge.** Each model finding is
   handed to a verifier whose job is to *disprove* it
   (confirmed / needs_validation / rejected). A judge pass then
   dedupes, applies confidence thresholds and severity caps, and
   honours your learnings.

The design is precision-first: evidence checks, adversarial
verification and confidence thresholds all bias toward showing
fewer, better-supported findings. Real-world precision is not
yet measured, though — the eval harness below is fixture-based
(seeded issues, fake provider), so its numbers verify pipeline
behaviour, not accuracy on real PRs. Calibrate on your own
history with `--eval` and learnings before trusting the gate.

## Quick start

```bash
# Local model (default: Ollama on localhost:11434, qwen2.5-coder).
# qwen2.5-coder is a 7B model, so the default tier is small —
# the small-model rules below apply until you configure a bigger
# model or set tier: explicitly.
localci review                 # review working-tree changes vs HEAD
localci review --staged        # staged changes only
localci review --base main     # branch vs main
localci review --no-model      # deterministic layer only (offline)
localci review --fix           # apply confirmed suggestions locally
localci review --json          # machine-readable output
```

Exit codes: `0` clean (or below `--fail-on`), `1` confirmed
findings at/above the threshold (default `warning`) **or a
required pre-merge check failed**, `2` usage/IO/model error.
Needs-validation findings never fail the run by themselves —
they only block `APPROVE` (see Review states).

## Model setup

Configuration lives in `.localci/review.yaml` (committable — keys
come from environment variables, never the file):

```yaml
provider:
  base_url: http://localhost:11434/v1   # Ollama
  model: qwen2.5-coder                  # 7B class
  # api_key_env: LOCALCI_REVIEW_API_KEY # only the two LOCALCI_REVIEW_* names may be named here
  # embeddings_model: nomic-embed-text  # optional; enables semantic retrieval
tier: small        # small | mid | frontier | routed — unset = small
                   # for the default 7B model, mid otherwise
fail_on: warning
min_confidence: 0.5
# no_model: true   # deterministic layer only (same as --no-model)
include:           # when set, only these paths are reviewed
  - "src/**"
exclude:           # exclude wins over include
  - "vendor/**"
instructions:
  - path: "api/**"
    text: "always check auth on new handlers"
context:           # repo context (Phase 2); shown with defaults
  enabled: true
  max_snippets: 5
  token_budget: 2000
```

Cloud BYOK example (any OpenAI-compatible endpoint):

```yaml
provider:
  base_url: https://openrouter.ai/api/v1
  model: anthropic/claude-sonnet-4
tier: frontier
# key: export LOCALCI_REVIEW_API_KEY=...   (never commit keys)
```

Environment overrides (env wins over file):
`LOCALCI_REVIEW_BASE_URL`, `LOCALCI_REVIEW_MODEL`,
`LOCALCI_REVIEW_TIER`, `LOCALCI_REVIEW_EMBEDDINGS_MODEL`.
The frontier provider has matching overrides:
`LOCALCI_REVIEW_FRONTIER_BASE_URL`, `LOCALCI_REVIEW_FRONTIER_MODEL`,
`LOCALCI_REVIEW_FRONTIER_API_KEY` (a frontier endpoint can be
introduced by env alone when a base URL is given).

The model key itself is read from an environment variable, never
the file: `LOCALCI_REVIEW_API_KEY` by default. Repo config may
name only `LOCALCI_REVIEW_API_KEY` /
`LOCALCI_REVIEW_FRONTIER_API_KEY` in `api_key_env` (allowlist —
naming any other environment secret is refused with a warning,
so a committed config cannot exfiltrate it to a model
endpoint). Operators who keep the key in a custom variable set
`LOCALCI_REVIEW_API_KEY_ENV` (or
`LOCALCI_REVIEW_FRONTIER_API_KEY_ENV` for the frontier), or the
serve config's `provider.api_key_env`. The frontier key comes
from `LOCALCI_REVIEW_FRONTIER_API_KEY` when set.

### Config reference

| Key | Default | Meaning |
|---|---|---|
| `provider.base_url` | `http://localhost:11434/v1` | Model endpoint (URL policy below) |
| `provider.model` | `qwen2.5-coder` | Model name |
| `provider.api` | auto | Wire protocol: `openai` \| `ollama` \| auto (loopback `:11434` → Ollama native `/api/chat`; else OpenAI-compatible). Ollama's `/v1` endpoint ignores `num_ctx` and silently truncates prompts, so Ollama endpoints use the native API |
| `provider.num_ctx` | tier default (small 8192, mid 16384) | Ollama context window (`options.num_ctx`, native API only). Env: `LOCALCI_REVIEW_NUM_CTX` |
| `provider.api_key_env` | `LOCALCI_REVIEW_API_KEY` | Env var holding the key (allowlist: only the two `LOCALCI_REVIEW_*` names from repo config) |
| `provider.embeddings_model` | unset | Enables embeddings-blended retrieval |
| `frontier.*` | unset | Second provider (same fields); verifier + routed escalation. `tier: routed` requires it |
| `tier` | `small` for the default 7B model, else `mid` | `small` \| `mid` \| `frontier` \| `routed` |
| `fail_on` | `warning` | Exit 1 on confirmed findings at/above: `critical` \| `warning` \| `info` \| `never` |
| `min_confidence` | `0.5` | Model findings below this confidence are dropped (clamped to [0,1]) |
| `no_model` | `false` | Deterministic layer only (same as `--no-model`) |
| `include` | unset (all paths) | Glob allowlist; when set, only matching paths are reviewed |
| `exclude` | unset | Glob denylist; wins over `include` |
| `instructions` | unset | Per-path prompt instructions (`path` glob + `text`) |
| `context.enabled` | `true` | Repo-context retrieval on/off (same as `--no-context` when false) |
| `context.max_snippets` | `5` | Similar-code snippets per chunk |
| `context.token_budget` | `2000` | Approx. context tokens per chunk (halved for `tier: small`) |
| `checks.*` | see Pre-merge checks | `title_regex`, `require_description`, `changelog_path`, `no_todo`, `test_coverage`, `binary_files`, `required` |
| `approve_when_clean` | `false` | Allow `APPROVE` review state when clean |
| `request_changes_on` | `critical` | `critical` \| `warning` \| `never` (semantics below) |
| `verify_fixes` | `false` | Verify fixes before offering them in PR mode (same as `--verify`) |

Unknown keys are errors, so typos fail loudly instead of being
silently ignored.

### Config trust rules (all modes)

- `base_url` must be **https**, except `http` for loopback hosts
  (`localhost`, `127.0.0.1`, `::1` — local Ollama). URLs with
  userinfo, query strings or fragments are rejected. At dial time,
  private/link-local destinations are blocked (SSRF guard); set
  `LOCALCI_REVIEW_ALLOW_PRIVATE=1` only for a self-hosted LAN
  endpoint you operate. Redirects stay on the original
  host:port and never downgrade https.
- The API key is sent only to **loopback** endpoints or to a
  `base_url` the **operator** chose (`LOCALCI_REVIEW_BASE_URL` /
  `LOCALCI_REVIEW_FRONTIER_BASE_URL` env, or the serve service's
  own config). A non-loopback `base_url` that only repo config
  chose never receives the key (with a warning): cloning a
  hostile repo and running `localci review` must not exfiltrate
  `LOCALCI_REVIEW_API_KEY` to the repo's endpoint. To use a
  hosted provider, set the base URL via env as the operator.
- `api_key_env` may not name CI/platform credentials
  (`GITHUB_TOKEN`, `GH_TOKEN`, `CI_JOB_TOKEN`,
  `LOCALCI_GITLAB_TOKEN`, `GITLAB_TOKEN`, `AWS_*`): a config that
  could point the model client at a CI token would exfiltrate it
  to `base_url`. Refused names fall back to
  `LOCALCI_REVIEW_API_KEY` with a warning.
- Unknown YAML keys are errors (typos fail loudly),
  `min_confidence` must be finite and is clamped to `[0,1]`.
- Secrets detected in code are redacted everywhere they could be
  republished: finding evidence (`api_key = "***"`), terminal and
  JSON reports, PR comments, `.localci/last-review.json`, and
  prompts sent to non-loopback providers. Deterministic secret
  findings still fire locally.

### PR mode: the PR head does not configure its own review

In `--pr` mode, configuration and learnings are loaded from the
**base ref** (`git show <base>:.localci/review.yaml`), never from
the PR checkout. A PR that edits `.localci/review.yaml` or
`.localci/learnings.yaml` is still reviewed under the base
configuration; the walkthrough notes that the gate changes were
ignored and take effect only after merge. When no base config is
available, defaults plus environment overrides apply.

Walkthrough state (incremental re-review, dismissals) is accepted
only from comments authored by the token's own identity, and the
stored head SHA must be a reachable commit — otherwise the
review starts fresh rather than trusting forged state. With a
**personal token** (token identity == PR/MR author) state is
never trusted — the author could forge the marker — and LocalCI
warns and re-reviews in full; use a dedicated bot/project token.
In PR/serve mode the repo index is also rebuilt from file
contents: a committed `.localci/index` (symbols or embeddings)
is never trusted from the untrusted checkout.

One-click suggestions on sensitive paths (auth, payments, crypto,
migrations, CI config) are posted only when fix verification
passed; otherwise the finding is posted without a suggestion
block, with the reason noted. `--fix` without `--verify` prints a
warning that applied fixes are unverified.

Two more trust-relevant behaviours:

- **State decisions use the full PR diff.** Findings, the review
  state and the exit code are always computed over the whole PR
  (`base...HEAD`). The incremental slice (previous head..HEAD)
  only prioritises which inline comments are new — a clean
  incremental slice can never approve over a critical finding
  from an earlier commit, and findings that stop reproducing on
  the full diff are reported as resolved.
- **Finding IDs are stable.** An ID hashes file + category +
  normalised evidence + enclosing symbol — deliberately not the
  line number — so the same issue keeps its ID when unrelated
  edits shift its line. Learnings, dismissals and PR dedupe key
  on these IDs.

Subprocesses LocalCI spawns over PR-head code (linters, `go vet`,
fix-verification probes) run with a scrubbed environment — CI
tokens are never inherited — plus timeouts and hardened git
invocations. In PR mode linters never load head config or head
code: eslint `--no-config-lookup` (head `eslint.config.js` is
JavaScript and executes on load), ruff `--isolated --no-fix`,
staticcheck/golangci-lint skipped (package loading over the head
tree; golangci-lint config can name plugin `.so` files), gofmt
unchanged (pure parser). Local review of your own code keeps
full project configs. That limits what hostile head code can
reach, but it does not make secrets-bearing triggers safe by
itself; see the trigger guidance under Post-PR review.

**Routed tier** runs the local model everywhere and escalates
high-risk files (auth, payments, migrations, security-named paths)
to a frontier model:

```yaml
provider: {base_url: http://localhost:11434/v1, model: qwen2.5-coder}
frontier: {base_url: https://openrouter.ai/api/v1, model: anthropic/claude-sonnet-4}
tier: routed
```

When a frontier model is configured it also acts as the verifier
(discovery/validation split). `tier: routed` without a frontier
provider is a configuration error — set `frontier.base_url`/
`model` (or `LOCALCI_REVIEW_FRONTIER_BASE_URL`) or pick another
tier.

## Model tiers — honest depth expectations

Review depth depends on the model. Nobody should expect frontier
depth from a 7B model:

| Tier | Example models | Expected review level |
|---|---|---|
| Small local (7B–8B) | qwen2.5-coder:7b, llama3.1:8b | **Medium.** Reliable on obvious bugs and missing error handling. Weak on subtle logic/security. The deterministic layer carries more weight. |
| Mid local (14B–32B) | qwen2.5-coder:32b, deepseek-coder | **Good.** Most everyday findings; occasional misses on deep logic. |
| Frontier BYOK | Claude / GPT-class via own key | **Deep.** Closest to commercial-reviewer depth; best subtle-issue recall. |
| Routed (recommended) | local fast pass + frontier on high-risk files | **Deep where it matters**, private and cheap elsewhere. |

**Small-model rules** (tier: small) keep a 7B model honest:
function-sized chunks, a JSON-only output contract (unparseable
model output gets one bounded repair retry — the truncated
response is sent back with an instruction to re-emit complete,
concise JSON; only if the repair also fails does that chunk
degrade to deterministic-only, and the run continues with
deterministic findings still reported),
mandatory verification with warning-and-above findings required
to survive verification twice, a severity cap (model-only
findings cannot exceed *warning* unless deterministic evidence
backs them), and explicit "deep review recommended" hints on
high-risk paths instead of pretending depth. The model is also
instructed not to report style, formatting or naming findings
at any tier.

## Learnings

Dismiss a finding and it stays dismissed — locally and on the PR:

```bash
localci review                    # note the finding ID in the output
localci review --dismiss 73cd6275c55a --note "intentional, see ADR-4"
```

Dismissals are stored in `.localci/learnings.yaml` and keyed by
the finding's **evidence hash + file**: dismissing one finding
suppresses that exact evidence in that file, not every future
finding of the same category. To deliberately widen a dismissal
to the whole category+path, add `--generalize`:

```bash
localci review --dismiss 73cd6275c55a --generalize --note "this pattern is fine here"
```

`--generalize` is broad by design — it suppresses future
findings of that category in that file, including ones you have
not seen — so use it only when the pattern is genuinely
acceptable there. One exception: `hardcoded-secret` findings
are never suppressed by a category-only learning; they require
an evidence-hash match, so a generalised dismissal can never
hide a new secret. (Hand-edited legacy entries with an empty
evidence hash keep the old category+path behaviour — except
for secrets.) Commit the file so the whole team shares one
calibration.

## Post-PR review (CI mode)

```bash
localci review --pr
```

PR mode posts one review with inline comments plus a walkthrough
summary comment that is updated in place on re-runs. It needs a
checkout of the **PR head** with full history (the base ref must
be reachable: configuration and learnings load from the base,
and the diff is `base...HEAD`), plus a token that can comment.

**Incremental posting, full-diff decisions:** the walkthrough
stores the last-reviewed head SHA and posted finding IDs.
Re-runs still evaluate the full PR diff for findings, review
state and exit code; the incremental slice only prioritises
which inline comments are new, so already-posted or dismissed
findings are not re-flagged and a clean new commit cannot
approve over an older critical.

### GitHub Actions

```yaml
name: LocalCI Review

on:
  pull_request:
  pull_request_review_comment:
    types: [created]   # lets @localci commands in review threads trigger a run

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      # SHA-pinned like this repo's own workflows (version in comment).
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          # PR head, not the default merge commit: inline comments
          # anchor to the head SHA, and the base ref must be
          # reachable for base-ref config loading.
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - name: Install LocalCI (checksum-verified)
        env:
          LOCALCI_VERSION: v0.11.1
        run: |
          BASE="https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/$LOCALCI_VERSION"
          curl -fsSL -o localci_linux_amd64.tar.gz "$BASE/localci_linux_amd64.tar.gz"
          curl -fsSL -o checksums.txt "$BASE/checksums.txt"
          grep " localci_linux_amd64.tar.gz$" checksums.txt | sha256sum -c -
          tar -xzf localci_linux_amd64.tar.gz
      - name: Review
        env:
          GITHUB_TOKEN: ${{ github.token }}
          # Model key (BYOK). Omit for a local-model/deterministic-only setup.
          LOCALCI_REVIEW_API_KEY: ${{ secrets.LOCALCI_REVIEW_API_KEY }}
        run: ./localci review --pr --base "origin/${{ github.event.pull_request.base.ref }}"
```

Notes:

- The job's exit code is the review gate: `1` on confirmed
  findings at/above `fail_on` or a failed required check.
- **Fork PRs:** `pull_request` runs from forks get a read-only
  token and no secrets, so comments cannot post and a cloud
  model key is unavailable (the run degrades to
  deterministic-only and says so). Treat fork-PR results as
  advisory, or re-run from a maintainer-controlled trigger
  after eyeballing the diff.
- **Trigger trust warning:** comment-event triggers
  (`pull_request_review_comment`, and `issue_comment` in
  general) run in the base repository's context **with secrets
  available**, even for fork PRs — unlike `pull_request`. The
  review parses PR-head code with linters constrained to never
  load head config/code (see above) and a scrubbed environment,
  but the LocalCI process itself holds the token and model key, so
  secrets-bearing triggers still need care. Prefer the
  `pull_request` trigger; if you enable comment triggers, put
  the job behind an environment with required reviewers, and
  never switch to `pull_request_target` with a head checkout.
- `@localci` commands typed in ordinary PR comments are read
  from the comment list at the start of the next triggered run
  (`pull_request` synchronize or a review-comment event), so
  they work without an `issue_comment` trigger. An
  `issue_comment` trigger also works: LocalCI reads the PR
  number from the event's `issue` payload and resolves the
  base commit from the API. The trust warning above applies
  in full to `issue_comment` — it runs with base-repo secrets
  even for fork PRs.

### GitLab CI

```yaml
localci-review:
  stage: test
  image: golang:1.23
  variables:
    LOCALCI_VERSION: "v0.11.1"
    GIT_DEPTH: "0"   # full history: the MR diff base must be reachable
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - |
      BASE="https://gitlab.com/api/v4/projects/89700074/packages/generic/localci/$LOCALCI_VERSION"
      curl -fsSL -o localci_linux_amd64.tar.gz "$BASE/localci_linux_amd64.tar.gz"
      curl -fsSL -o checksums.txt "$BASE/checksums.txt"
      grep " localci_linux_amd64.tar.gz$" checksums.txt | sha256sum -c -
      tar -xzf localci_linux_amd64.tar.gz
    - ./localci review --pr
  # LOCALCI_GITLAB_TOKEN (masked CI variable): project/personal
  # access token with the `api` scope. CI_JOB_TOKEN cannot post
  # MR notes (verified live 2026-12-02). Model key: store it as
  # a masked variable named by provider.api_key_env (default
  # LOCALCI_REVIEW_API_KEY).
```

GitLab specifics, stated plainly:

- MR pipelines provide `CI_MERGE_REQUEST_IID` and
  `CI_MERGE_REQUEST_DIFF_BASE_SHA`; LocalCI uses them for the
  target and the trusted base ref. Posts MR discussions on the
  exact lines plus the walkthrough note.
- **Notes cannot natively trigger pipelines.** GitLab has no
  "run a pipeline when a note is added" rule. `@localci`
  commands in MR notes are picked up on the next MR pipeline
  run (comments are read at run start). To react immediately,
  point a Note webhook at a small relay you control that calls
  the pipeline trigger API (`POST /projects/:id/trigger/pipeline`
  with a trigger token) — a webhook alone cannot start a
  pipeline. The same secrets caution as GitHub applies: a
  note-triggered pipeline runs with your CI variables, so gate
  the relay (e.g. only trigger for MR authors, require a
  protected variable scope) rather than exposing it raw.

## Eval harness

```bash
localci review --eval internal/review/testdata/eval
```

Runs the pipeline over golden fixtures (seeded issues with
annotated ground truth, fake provider) and reports precision /
recall / F1. Fixture numbers measure pipeline behaviour, not
real-world model accuracy — grow the golden set with your own PRs
to calibrate prompts and thresholds.

## Repo context (Phase 2)

Phase 1 reviewed the diff alone. Phase 2 gives the reviewer the
rest of the repo: a local index of symbols, references, imports
and tests, built into `.localci/index/` (pure Go, embedded in the
binary — no server, no external store).

```bash
localci index            # build/refresh the index (incremental)
localci index --status   # files/symbols/refs, staleness, size
localci review           # auto-refreshes the index when stale
localci review --no-context   # diff-only review, no index
```

The index walks the repo honouring `.gitignore` (via
`git ls-files`), skips binaries, generated files, vendored code
and lockfiles, and extracts:

- **Symbols** — Go functions/methods/types via `go/parser`
  (with canonical type signatures), Rust functions/methods/
  traits/types via a stateful extractor (canonical signatures;
  see *Rust support* below), JS/TS and Python
  functions/classes via regex-level extraction.
- **References** — call sites and selector uses, resolved by
  name plus a package/import guard for Go.
- **Test associations** — `foo.go` ↔ `foo_test.go`,
  `foo.py` ↔ `test_foo.py`, `foo.ts` ↔ `foo.test.ts`, …
- **A lexical (BM25) document set** — one document per symbol
  body, tokenised identifiers and comments.

Refresh is incremental: per-file content hashes mean only changed
files are re-extracted. Add `.localci/index/` to your `.gitignore`
(it is machine-local cache; `.localci/learnings.yaml` stays
committed).

> **Index format upgrade (v0.15.0):** the on-disk index format
> moved to version 4 (Rust symbols now record trait ownership;
> version 3 added the dot-method call marker). An older index is
> rejected with a rebuild instruction rather than silently
> misread — run `localci index --rebuild` once after upgrading.
> Reviews auto-refresh a stale index, so in practice this is
> invisible unless you pin index files.

### Context retrieval

For each review chunk the reviewer retrieves, in priority order:

1. definitions of symbols the chunk uses,
2. direct callers of changed functions,
3. the associated test file,
4. the top-k most similar snippets (BM25; blended 50/50 with
   embedding similarity when embeddings are configured),
5. recent commit subjects touching the file (`git log`, last 5).

Retrieved code is injected into the model prompt as a delimited
**Repository context** section with real file paths and line
numbers, under a token budget. Findings may cite a context file
(e.g. a caller the change breaks); their evidence is validated
against the indexed file content, and only for files actually
sent as context. Such findings are marked context-only: they
appear in reports and the PR walkthrough, but are not posted as
inline comments (their line is outside the diff).

```yaml
context:
  enabled: true        # default
  max_snippets: 5      # similar-code snippets per chunk
  token_budget: 2000   # approx. context tokens per chunk (halved for tier: small)
```

### Cross-file deterministic checks

Three rules run in the deterministic layer using the index plus
pre-change file versions from git:

- **`cross-file/signature-change`** (warning): an exported Go
  or Rust function/method signature changed (type-only
  comparison — a rename-only change does not count, and
  appending a variadic parameter is treated as compatible)
  while in-repo callers were not updated in the same change.
  Stale caller locations are named in the finding.
- **`cross-file/removed-symbol`** (warning): an exported symbol
  was removed (or its file deleted) but is still referenced
  elsewhere. One finding per referencing file, anchored at the
  reference. Symbols that moved to another file in the same
  package are not flagged.
- **`cross-file/missing-test-update`** (info): exported API
  changed but the associated test file is not part of the
  change. The nudge is gated on a signature delta: body-only
  edits and pure renames of exported functions do not trigger
  it, while a changed signature or a genuinely new exported
  symbol does. A nudge, not a gate.

Unexported symbols are ignored, generated files never reach the
index, and ambiguous same-name methods (different receivers, one
package) are skipped rather than guessed at.

### Rust support

Rust files are indexed alongside Go: free functions, impl
methods, trait declarations and their impls, types, aliases,
consts/statics, `use` imports and call references, with a
canonical signature of `(param types) -> return` (parameter
names, `self` and lifetimes dropped). The cross-file rules
above apply: a trait method's signature change flags
trait-in-scope callers, and a trait declaration plus its impls
count as one logical method for the ambiguity guard.

Honest limits, stated plainly:

- **Macros are invisible.** Items generated by macros
  (including `macro_rules!` bodies) are not extracted, and
  macro invocations are not treated as calls. A signature
  change inside a macro definition will not be cross-checked.
- **`cfg` is not evaluated.** Gated items are extracted
  unconditionally. When one file defines the same symbol
  twice under different `cfg` variants, the signature-change
  rule skips that symbol rather than guessing which variant
  changed.
- **Bounds are not part of the signature.** Generic bounds
  and `where` clauses are ignored by the canonical signature,
  so a bound-only change is not flagged as a signature change.
- **Resolution is name-based**, with a module/crate guard:
  method calls resolve by name within the crate when the
  receiver is unambiguous, and are skipped when it is not.
  There is no type inference for receivers.

Literal/comment stripping is stateful across lines (multi-line
raw strings, nested block comments, char literals vs
lifetimes), so braces inside strings do not disturb body-span
detection.

### Embeddings (optional)

Set an embeddings model to blend semantic similarity into
retrieval:

```yaml
provider:
  base_url: http://localhost:11434/v1
  model: qwen2.5-coder
  embeddings_model: nomic-embed-text   # or LOCALCI_REVIEW_EMBEDDINGS_MODEL
```

Snippet vectors are computed via the same endpoint's
`/embeddings` API during `localci index` (incrementally — only
new/changed snippets) and stored in
`.localci/index/embeddings.json`. Retrieval then blends BM25 and
cosine similarity 50/50. Without an embeddings model, retrieval
is lexical-only. An embeddings failure degrades to lexical-only
with a warning; it never blocks a review.

### Honest limits of the index

Name resolution is name-based (plus the Go package/import
guard), not full type checking: same-named symbols in different
packages can conflate, and interface satisfaction changes are
not detected. JS/TS/Python extraction is regex-level. The index
is a retrieval and cross-reference aid for review, not a
compiler.

## CodeRabbit-parity polish (Phase 3)

### Walkthrough

The PR/MR walkthrough comment (still one comment, updated in
place) now carries:

- a **changes table**: per-file `+added/-removed`, changed
  symbols, and a one-line summary — model-written when a model
  is configured, deterministic (`+3/-1 lines; changed: Greet`)
  otherwise;
- a **Mermaid change diagram** generated deterministically from
  the symbol graph: changed symbols plus their in-diff
  callers/callees, capped at 15 nodes (hub symbols win the
  budget), skipped for trivial diffs;
- **findings grouped by severity** with file links and a fix
  column (`✅ verified` / one-click suggestion / suggested);
- **files needing attention** (sensitive paths, migrations,
  critical findings) and a **review-effort estimate**
  (tier base + size + findings — a planning hint, not a
  measurement).

The terminal report opens with the same change summary.

### One-click autofix suggestions

Confirmed findings whose suggestion passes the evidence guard
against current file content are posted as committable
suggestions: GitHub ```` ```suggestion ```` blocks (multi-line
via `start_line`), GitLab ```` ```suggestion:-N+0 ```` blocks
anchored at the last replaced line. Needs-validation findings
never carry one-click fixes.

### Fix verification

`localci review --fix --verify` (or `verify_fixes: true` in PR
mode) verifies each suggestion before it is offered/applied:

1. apply the patch to a temp copy (git worktree when available);
2. parse check (Go via `go/parser`, Python via `python3`
   compile when present) and `go vet` for Go packages that only
   import the standard library;
3. run the affected tests (associated via the repo index) in a
   container matching the repo fingerprint.

Outcomes are labelled honestly:

- **verified** — `fix verified (build+tests)` when affected
  tests ran and passed, or `fix verified (build)` when the
  patch passed `go vet` and no affected-test command is known
  (or tests were skipped). Only verified fixes count as
  verified.
- **syntax-checked** — `fix syntax-checked (parse only; …)`:
  the patch parses but build/tests did not run (no test command
  known for the file, or no vet coverage). This is **not**
  verified; the suggestion stays available on non-sensitive
  paths but never counts as a verified fix.
- **failed** — suggestion removed, finding marked
  `fix unverified: <reason>` (does not parse, new vet failures,
  affected tests failed, evidence no longer matches).
- **unavailable** — no Docker / no toolchain / no check for the
  language: suggestion kept, marked unverified; missing
  infrastructure is not treated as a fix failure. On sensitive
  paths, anything short of **verified** withholds the one-click
  suggestion block.

Results are cached in `.localci/fixcache/` keyed by finding +
file + suggestion hashes. With `--fix --verify`, only verified
fixes are applied locally; without Docker, fixes are still
offered, marked with whichever label above they earned.

### Pre-merge checks

Deterministic pass/fail gates, shown in the walkthrough and the
terminal report. A failed *required* check exits 1 locally and
requests changes in PR mode (unless `request_changes_on: never`
— see Review states). There are six checks:

| Name | Fails when |
|---|---|
| `title` | PR title doesn't match `title_regex` (skips when unset or no PR metadata) |
| `description` | PR description is empty (skips in local mode) |
| `changelog` | code changed but `changelog_path` wasn't updated (skips when the file is absent) |
| `todo` | a TODO/FIXME/XXX/HACK was added |
| `tests` | changed exported symbols have no test updates (skips without the index) |
| `binary` | binary files were added — reports **fail** status but is **not required by default**, so it warns without gating |

```yaml
checks:
  title_regex: "^(feat|fix|docs): .+"   # unset = skip
  require_description: true             # default true (PR mode)
  changelog_path: CHANGELOG.md          # skipped when absent
  no_todo: true                         # no TODO/FIXME added
  test_coverage: true                   # changed exports need test changes
  binary_files: true                    # fail-status on added binaries
  required: [title, description, changelog, todo]  # default; add tests/binary to gate on them
```

Checks whose inputs are unavailable (no PR metadata locally, no
index) report `skip`, never a guessed pass/fail. A non-required
failed check (e.g. `binary` by default) still blocks `APPROVE`
but does not exit 1 or request changes.

### Review states

In PR mode LocalCI submits a real review state:

- `REQUEST_CHANGES` when confirmed findings reach the
  `request_changes_on` severity (`critical` default, or
  `warning`), or a required check fails.
  `request_changes_on: never` disables **both** triggers —
  findings and required-check failures alike — so the review
  state stays `COMMENT`/`APPROVE` and required checks no
  longer gate via the review state. (The exit code is
  separate: a failed required check still exits 1 even with
  `never`.) On GitLab (no native request-changes) the
  walkthrough carries the banner instead.
- `APPROVE` only with `approve_when_clean: true` **and** zero
  confirmed findings **and** no failed checks **and** no
  unresolved needs-validation finding at warning-or-above —
  "cannot decide" is not "clean", so needs-validation blocks
  approval even though it never fails the run. Auto-approve
  is off by default and never happens implicitly. (GitHub
  rejects approve/request-changes from the PR author;
  LocalCI falls back to `COMMENT` so findings still land.)
- Otherwise `COMMENT`.

### Review commands

The PR/MR **author** can drive LocalCI from comments:

| Command | Effect |
|---|---|
| `@localci review` | full re-review, ignoring incremental state |
| `@localci explain <finding-id>` | reply with evidence, context, and why the issue class matters |
| `@localci fix <finding-id>` | post/refresh the one-click suggestion |
| `@localci dismiss <finding-id> [note]` | add a learning, suppress the finding, resolve the thread where the API allows (GitLab discussions; GitHub thread resolution needs GraphQL and is not done) |
| `@localci docstring` | post doc-comment suggestions for changed exported symbols that lack them (model-written when a provider is configured, template otherwise; evidence-checked like fixes) |

Commands are processed once (comment IDs tracked in the
walkthrough state). Dismissals in CI are carried in the
walkthrough state because the CI checkout cannot commit the
learnings file back — commit `.localci/learnings.yaml` from a
local dismiss to share it repo-wide.

**Trigger requirement:** commands are read at the start of a
`localci review --pr` run, so a command takes effect on the
next run the workflow triggers. The complete workflows under
[Post-PR review](#post-pr-review-ci-mode) cover this: GitHub
`pull_request` (plus `pull_request_review_comment` for
immediate command handling, with the secrets warning there),
GitLab MR pipelines. GitLab notes cannot natively trigger
pipelines — see the webhook-relay guidance in that section.

## What LocalCI Review does not do yet

- Linked-issue context is service-mode only (`localci serve`
  fetches referenced issues into the review context); CI mode
  uses the PR title/body only.
- GitHub review-thread resolution on dismiss (GraphQL-only;
  GitLab discussions resolve today).
- Fix verification's container test stage needs Docker; without
  it, verification degrades to parse/vet and says so.

See [REVIEW_PRACTICES.md](REVIEW_PRACTICES.md) for the industry
practices this design follows, and `skills/` for the review skill
packs.

## Findings JSON contract (schema 1.0)

`localci review --json` and `.localci/last-review.json` emit
the findings envelope defined by
[findings-schema-1.0.json](findings-schema-1.0.json), stamped
`"schema_version": "1.0"` (emitted since v0.13.0; absence means
a pre-1.0 emission of the same shape). The envelope carries the
findings (each with `source` origin — `rule:<id>`,
`linter:<tool>`, or `model` — verification `state`,
`context_only`, `suggestion_ready`, and `fix_verified` flags),
pre-merge `checks`, the change summary, and the decided
`review_state`.

Consumers of this contract (dashboards, the platform UI) may
store, display, filter, and aggregate findings. They must
never upgrade a finding's severity or verification state,
present an unverified model finding as deterministic, or
auto-approve a change on model output alone — severity caps
and verification are applied by LocalCI before emission.
Evidence is secret-redacted at construction, so the JSON is
safe to store and display. See [CONTRACTS.md](CONTRACTS.md)
for the full binary contract.
