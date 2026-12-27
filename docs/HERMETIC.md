# Hermetic runs — cache, flaky quarantine, replay

LocalCI's fingerprint is not just for diffs. Every real
(non-dry-run) `localci run` records the exact environment it
ran under, and that identity — the **fingerprint hash** — keys
three things:

1. a **job cache**: same environment + same job + same inputs =
   same result, replayed without re-running;
2. **flaky-test detection**: a test that passes and fails under
   the *same* fingerprint hash, commit, image, command, env and
   working tree is flaky by definition;
3. **replay**: any failed job can be re-run locally in a container
   matching its recorded environment, with one command.

## The fingerprint hash

`fingerprint.Hash` is the SHA-256 of the fingerprint's canonical
JSON (sorted keys). Excluded on purpose:

- `captured_at` — identity must not change every capture;
- `git_commit` — the commit is a separate key component: cache
  keys hash the working-tree contents directly and flaky
  grouping carries the commit explicitly, so a commit that does
  not change the tree a job reads must not bust the cache;
- `cpu_count` / `memory_mb` — hardware, not environment identity;
- `env_values` — opted-in values (recorded only for vars named
  with `--include-values`) are never keyed on: identity is
  about which vars exist, not their contents. Cache keys hash
  env values without recording them — see below;
- `lockfile_packages` — derived detail; lockfile hashes already
  identify the same content.

Two captures of the same environment — different times, different
hardware, different commits — hash identically. Change a runtime
version, a timezone, a lockfile, or an env var *name*, and the
hash changes.

## Job cache

```bash
localci run --cache -- go test ./...
localci run --cache --name test --cache-inputs 'src/**/*.go' -- npm test
localci cache list
localci cache prune --older-than 30d
```

**Cache key** = SHA-256 over canonical JSON of:

- the fingerprint hash (the exact environment),
- the job name (`--name`, else the workflow job, else the command),
- the command (or workflow step script),
- whether the command ran as a workflow script (script flag —
  the same text as argv vs `bash -e -c` script is a different job),
- the resolved container image,
- hashes of the cache-input files,
- env assignments as `NAME=sha256(value)` (a value change busts
  the key; values are never stored),
- the sorted service images,
- the working directory and shell, and per-service detail
  (service name + image + hashed env + ports + health command):
  the same command in a different workdir/shell, or against a
  differently named/configured service, is a different run.
  (Added in the security hardening pass: entries stored before
  it simply miss once and are re-stored under the new key.)

**Default inputs:** the whole working tree the job reads — every
git-tracked file plus every untracked non-ignored file
(`git ls-files -co --exclude-standard`), each content-hashed — so
editing any source file busts the cache. The workflow file (with
`--workflow`) is included under its normalised relative path.
Repeatable `--cache-inputs <glob>` (relative to `--dir`) adds
more files; `**` matches across directories (`src/**/*.go`
matches `src/a.go` and `src/sub/b.go`), a glob matching a
directory expands recursively with a warning, and a glob matching
nothing warns. LocalCI's own state (`.localci/`), the cache and
artifacts directories, and the `--junit` output file are excluded:
they are outputs, and hashing them would make every run a miss.

> **Honest limit:** outside a git repository the tree cannot be
> enumerated, so inputs fall back to lockfiles + workflow with a
> loud warning — source changes then do **not** bust the cache
> unless your `--cache-inputs` globs cover them. Inside a git
> checkout, ignored files (`.gitignore`) are not inputs: if a job
> reads a generated, ignored file, cover it with `--cache-inputs`
> or generate it inside the job.

On a **hit**, LocalCI prints the stored outcome (exit code,
duration, log tail), restores stored artifacts if
`--cache-artifacts <dir>` was used when storing, records a
history entry marked `cached`, and exits with the stored code —
the command does not run. Restores are clean: files a previous
restore placed that the new entry no longer contains are removed
(a manifest in the destination tracks exactly what restores own;
your other files are untouched). If `--cache-artifacts` is given
but the hit entry stored no artifacts, the hit is treated as a
miss and the job runs. On a **miss** it runs, stores
`result.json` + `log.txt` (+ artifacts) under
`.localci/cache/<key>/`, and prints the key. Entries are written
atomically (temp directory, `result.json` last, rename), and a
corrupt or partial entry counts as a miss, never an error.
Docker infrastructure failures (daemon unreachable, image pull
failed) are not cached and not recorded — the job never ran.
Job failures (the command's own exit code, including 127 from
inside the container) are cached like successes. Stored logs
keep the last 4 MB with a truncation marker; run output is
capped in memory at 16 MB with the full log streamed to a spill
file.

`--dry-run --cache` prints the would-be command and the cache
state, restores nothing, records nothing, and exits 0.

Cache entries live in `<dir>/.localci/cache` (override with
`--cache-dir`; relative `--cache-dir`/`--cache-artifacts`/
`--junit` paths resolve against `--dir`). They are local state —
do not commit them. `localci cache list` shows corrupt entries
as corrupt. `localci cache prune --older-than 30d` (also `2w`,
`12h`; `0` prunes everything) removes old entries and always
removes corrupt/partial ones.

## Run history and flaky detection

Every real `localci run` appends one JSON line to
`.localci/history.jsonl`: timestamp, job, command, image,
fingerprint hash **and the fingerprint** (replay needs it; the
bulky lockfile package inventory is trimmed), git commit, exit
code, duration, env hash + env names, service entries, dirty
flag + working-tree hash, and per-test results when available:

- `go test -json` commands are parsed automatically (token-based
  detection; `-json=false` disables it);
- `--junit <path>` reads a JUnit XML file after the run (pytest,
  jest-junit, surefire, …). The file is deleted before the run
  and must be produced fresh — a stale file is ignored with a
  warning.

History loading is forgiving but never silent: corrupt,
oversized and empty lines are skipped and counted in warnings,
and records are sorted by timestamp.

```bash
localci flaky                 # report flaky tests/jobs
localci flaky --runs 50       # last 50 fresh runs of each job
localci flaky --json          # machine-readable
```

A test (or job) is **flaky** when it both passed and failed under
the same group identity — fingerprint hash, git commit, image,
command, env hash and working-tree hash — within the window
(the last N fresh runs *of that job*; the outcome just before
the window still counts as flip context). A failure that first
appears after any of those change is a real failure, not
flakiness — the grouping is what separates the two. Flips count
outcome transitions (pass→fail→pass = 2 flips). Cached runs,
Go-test-cache results, and runs with incomplete test evidence
never count as test evidence; runs with no fingerprint hash or
commit are excluded with a warning, never silently pooled. A
test that failed and passed within one run (JUnit
`flakyFailure`, `go test -count` with mixed iterations) is
flaky evidence by itself.

## Quarantine

```bash
localci flaky quarantine --min-flips 2   # writes .localci/quarantine.yaml
localci run --quarantine -- go test -json ./...
```

`flaky quarantine` writes `.localci/quarantine.yaml` — committed
with the code, so the whole team shares one list, reviewed like
any other change. Entries carry flip count and first/last seen.
Only tests can be quarantined (job-level flakiness is reported
but never quarantined; legacy job entries in the file are
ignored with a note). `--min-flips` applies per group: a test
qualifies when one group identity reaches the threshold — flips
summed across different environments prove nothing. Matching is
exact on package+name: a package-less entry matches only
package-less tests.

With `--quarantine`, a run whose **only** failing tests are
quarantined exits 0 and prints exactly which tests were let
through — **and only when the test evidence is complete**. A
build failure, a panicked test binary, a package that failed
with no failing test, or JUnit counts that disagree with the
parsed cases mark the evidence incomplete: real failures may be
hiding behind them, so quarantine cannot excuse the run. Any
non-quarantined failure still fails the run. Without per-test
results (no `-json`, no `--junit`) LocalCI cannot prove
quarantine-only failure, so the failure stands — quarantine never
silently swallows an unexplained red run.

Quarantine is a pressure valve, not a fix. `localci flaky` also
flags quarantined tests that passed their last 3 appearances
within one group and still appear at least 3 times in their
job's last 20 fresh runs as **unquarantine candidates** — remove
the entry once the flake is actually fixed. Entries are never
removed automatically.

## Replay

```bash
localci replay --last-failed
localci replay --last-failed --dry-run
localci replay --job test
localci replay --fingerprint ci.json --job test
localci replay --fingerprint ci.json -- npm test
localci replay --from-platform bundle.json
localci replay --from-platform bundle.json --step Vet --dry-run
localci replay --from-platform bundle.json --jobspec spec.json
```

### Replaying a platform bundle (`--from-platform`, since v0.14.0)

`--from-platform <bundle.json>` (or `-` for stdin) replays a
platform JobResult bundle (JobResult v1.2): the bundle is
validated against the JobResult schema semantics (required
fields, enums, timestamps, image grammar, and the
`fingerprint_hash` integrity check — a mismatch is rejected as
a corrupt bundle), transformed into history records (one per
executed step), and replayed through the same engine as
history replay:

- **image**: `image_actual` verbatim — digest-pinned by the
  platform, never replaced by a runtime-derived tag. A
  non-digest `image_actual` replays with a warning;
- **step selection**: the first failed step by default, or
  `--step <name>`; a successful job replays its first executed
  step and says so. Steps with `exit_code: null` never
  executed and produce no record;
- **services, TZ/locale, env names** come from the bundle
  exactly as for recorded runs;
- **fail-closed**: an executed step without exactly one
  `command`/`script` echo (the v1.2 self-containment rule) is
  rejected with exit 2 and no partial replay — LocalCI never
  guesses the command it is about to run. Pre-v1.2 bundles
  (no `job_name`, no echoes) replay when the matching JobSpec
  is supplied with `--jobspec`; name and echoes then come from
  the JobSpec. `--job <name|id>` asserts the bundle's job.
  Unknown bundle fields are ignored (contract hygiene).

The golden bundle from the platform spec round-trips as a
permanent acceptance test
(`internal/hermetic/platform_test.go`): transform → select →
dry-run must reproduce the recorded digest image, digest
service, and command.

`--last-failed` takes the most recent genuinely failed run from
history (cached and quarantine-excused runs are skipped) and
re-runs it locally in a container matching its recorded
fingerprint:

- **image**: the image the run actually used, when recorded.
  Otherwise the official image of the runtime the command
  exercises (wrappers included: `mvnw`/`gradlew` → Java,
  `gotestsum` → Go), tagged with the recorded version
  (`golang:1.23`, `node:20.11`, `python:3.12`,
  `eclipse-temurin:21`, legacy Java `1.8.x` → `8`). Replay warns
  when the recorded image differs from the derived one, when a
  tag truncates the recorded version (`1.23.4` → `1.23`), and
  when the fingerprint records additional runtimes the image
  does not provide — it never silently swaps environments;
- **timezone and locale** applied (`TZ`, `LANG`). Capture
  resolves the real zone (TZ env → `/etc/localtime` → offset),
  never `Local`; a recorded `Local` timezone is warned about,
  not emitted. Recorded env var *names* are warned about too —
  their values were never stored, so pass `--env` to provide
  them;
- **services** the run used, started detached like
  `run --service`, with env/ports/healthchecks from the workflow
  service definitions. An already-running service with the same
  image is reused; a different image under the same name is an
  error. Readiness waits on the Docker healthcheck when one
  exists, else a TCP/HTTP probe or a still-running check.

`--job <name>` replays the job's **latest command** with its
**failed run as context**: the failed run supplies the recorded
fingerprint, image and service context (when the job has no
failed run, the latest run's own environment is used, and
LocalCI says so). `--fingerprint ci.json` replays against a
CI-captured fingerprint instead: `--job <name>` takes the latest
command from that job's history (the failed run supplies the
recorded image/service context), or pass the command after `--`.

Replay captures this machine's fingerprint **before** the run
(so run artefacts cannot pollute the diff), headlines any commit
mismatch between the recorded run and current HEAD, and after
the run prints the fingerprint diff — the container is what
compensates for those differences.

> **Verification note:** the replay container path is verified
> by dry-run/fake-docker tests and smoke runs (the exact docker
> argv, image choice, env, and diff output), and since v0.14.0
> by a real-Docker execution on the OCI VM (Docker 29.1.3,
> linux/arm64): a platform bundle replayed end-to-end with a
> digest-pinned image, a live service reached over the replay
> network, and the recorded exit code passed through. That
> proof covers one host and argv-form commands; script-form
> real execution shares the same container path and remains
> dry-run/fake-docker verified.

## Exit codes

- `run` — the command's exit code (stored code on a cache hit;
  0 when `--quarantine` excuses quarantined-only failures on
  complete evidence; 2 for LocalCI's own errors — usage/IO
  errors and Docker infrastructure failures, which are never
  cached or recorded. A container command exiting 2 itself is
  passed through as 2 and is indistinguishable by code alone;
  stderr distinguishes them).
- `cache`, `flaky`, `replay` — 0 on success, 2 on usage/IO
  errors; `replay` returns the replayed command's exit code.

## Cache signing (J2)

Opt-in Ed25519 signing of cache entries. `localci cache keygen`
creates `~/.config/localci/cache-signing.key` (0600) +
`cache-signing.pub`; env overrides
`LOCALCI_CACHE_SIGNING_KEY_FILE` / `LOCALCI_CACHE_VERIFY_KEY_FILE`.
With a private key, entries are signed on write (`signature.json`
beside the entry); with verify keys configured, unsigned or
invalid entries are a cache miss and are evicted — never an
error, never a blocked run. No keys = unsigned behaviour exactly
as before. A configured-but-broken key file is a loud error.

The signed content hash covers `result.json`, `log.txt` **and
the stored artifact tree** (sorted paths + contents, with an
explicit marker when no artifacts were stored, so removing the
artifacts directory also invalidates the entry), and
`project_id` is pinned to `local` at verify time rather than
trusted from `signature.json`. Compatibility note: entries
signed before artifacts joined the content hash fail
verification under the new hash and are miss + evict (the
designed J2 failure mode), then re-stored signed; a platform
verifier must adopt the same content definition or it will
likewise miss those entries.
