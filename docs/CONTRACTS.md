# Binary contracts — the surface other tools may rely on

LocalCI is consumed by other programs (notably the
local-ci-platform runner) through its CLI. This page is Repo A's
side of the binary invocation contract: what is stable, what is
versioned, and what is explicitly **not** contracted. Contracted
surfaces change additively only; changing a contracted flag,
output shape, or exit code is a major contract change.

All contract payloads carry `"schema_version": "1.0"`.

## Contract commands (CCR-1, since v0.13.0)

### `localci fingerprint hash [--fingerprint FILE] [FILE]`

Reads fingerprint JSON (file, positional FILE, or stdin) and
prints one JSON object:

```json
{"schema_version":"1.0","fingerprint_hash":"<sha256 hex>","canonical_json":"<canonical fingerprint JSON>"}
```

The hash is SHA-256 over the canonical JSON (volatile fields
`captured_at`, `git_commit`, `cpu_count`, `memory_mb`,
`env_values`, `lockfile_packages`, `format_version` excluded;
`env_names` sorted/deduplicated; nil maps ≡ empty). Exit 0 on
success, 2 on unreadable/invalid input (including empty or
JSON-null input). Older fingerprints hash identically to their
modern captures of the same environment.

### `localci cache-inputs [--dir DIR] [--workflow FILE] [--cache-inputs GLOB ...]`

Collects the cache input set exactly as `run --cache` does
(`CollectInputsDetailed` semantics: every git-tracked plus
untracked non-ignored file, content-hashed; lockfiles +
workflow fallback outside git, with a warning) and prints:

```json
{"schema_version":"1.0","inputs":{"path":"<sha256 hex>", "...":"..."},"tree_hash":"<hex>","git":true,"dirty":false,"warnings":[]}
```

`tree_hash` is present only in git mode. Input-set selection is
Repo A behaviour: consumers invoke this command (or the
`collect` form of `cache-key`) rather than replicating the
tree walk.

### `localci cache-key`

Reads one JSON request on stdin:

```json
{
  "fingerprint_hash": "<hex>",          // or "fingerprint": { ... }
  "job": "test",
  "command": ["go", "test", "./..."],
  "script": false,
  "image": "golang:1.23",
  "inputs": {"go.mod": "<sha256 hex>"},
  // or "collect": {"dir": ".", "workflow": "", "globs": []},
  "env_assignments": ["NODE_ENV=production"],
  "services": ["db=postgres:16", "redis:7"],
  // optional, additive: join the key material when present;
  // absent = byte-identical to the original contract
  "workdir": "/work/sub",
  "shell": "bash",
  "service_detail": ["db=postgres:16|env=POSTGRES_PASSWORD=<sha256>|ports=5432:5432|health=<sha256>"]
}
```

Prints:

```json
{"schema_version":"1.0","cache_key":"<hex>","fingerprint_hash":"<hex>","env_hashes":["NAME=<sha256 hex>"],"env_hash":"<hex>","key_material_json":"<exact bytes hashed>"}
```

Semantics pinned by the golden vectors
(`internal/hermetic/testdata/cache-key-vectors.json`, run as
tests): env assignments hash as `NAME=sha256(value)` (first-`=`
split, duplicate name last-wins, bare name reads host env);
services pass through extraction (image part only, sorted,
deduplicated — dedupe lives in extraction, not the key
function); image is keyed verbatim (tag, digest, and
tag@digest are three different keys); `script` distinguishes
workflow-script runs. `key_material_json` is included so a
second implementation can debug divergence byte-for-byte.
Exit 2 on a malformed request or a request with neither
`fingerprint_hash` nor `fingerprint`.

## Platform bundle replay (Phase 1, since v0.14.0)

### `localci replay --from-platform <bundle.json|-> [--step STEP] [--jobspec FILE] [--job NAME|ID] [--dry-run] [--error-json]`

Consumes a platform replay bundle (`{bundle_version: "1.0",
job_result, fingerprint}`, JobResult v1.2) or a bare
JobResult. Contracted behaviour:

- **Validation** (exit 2, `usage_error` under `--error-json`):
  JobResult required fields, status enums, RFC 3339
  timestamps, image-reference grammar, and
  `fingerprint_hash` recomputed over the embedded fingerprint
  (mismatch = corrupt bundle, rejected). Unknown fields are
  ignored.
- **Transform**: one history record per executed step
  (`exit_code: null` → no record); `timestamp` ← `started_at`,
  `dirty` = false, `cached` ← step cache outcome `hit`,
  `quarantined_only` = false; image = `image_actual` verbatim
  (never a derived tag); services rendered sorted as
  `name=image_actual`; script echoes become
  `command: [scriptText]` with the script flag.
- **Fail-closed echo rule**: an executed step must carry
  exactly one of `command`/`script` echo — from the bundle, or
  from the matching `--jobspec` step for pre-v1.2 bundles.
  Both or neither → exit 2, no partial replay. (The JobResult
  JSON Schema does not yet machine-enforce the echo; this
  check is the enforcement.)
- **Selection**: first failed step by default; `--step`
  names one; a successful job replays its first executed step
  with a note. Exit code = the replayed command's exit code,
  as for all `replay` forms.
- `--from-platform` cannot combine with `--last-failed` or
  `--fingerprint`, and takes no command after `--` (the
  command comes from the bundle).

## Structured error channel (CCR-2, since v0.13.0)

`run` and `replay` accept `--error-json` (or
`LOCALCI_ERROR_JSON=1`). On failure, one final stderr line is
appended after the existing output:

```
localci-error: {"schema_version":"1.0","kind":"usage_error","exit_code":2,"message":"..."}
```

`kind` is one of:

- `usage_error` — bad flags/inputs; the job never ran.
- `infra_failure` — Docker/infrastructure failure; the job did
  not run or did not complete.
- `executed_command_failed` — the command ran and exited
  non-zero; `command_exit_code` carries its real exit code
  (this is what disambiguates a container exiting 2 from a
  usage/infra 2).

Exit codes and existing stderr text are **unchanged** with or
without the flag; without it, output is byte-identical to
pre-CCR-2 releases. Consumers should parse the last
`localci-error:` line when present and fall back to
signature-based classification (ambiguous exit 2 = infra
failure) when absent.

## Findings contract

`localci review --json` and `.localci/last-review.json` emit
the findings envelope at schema **1.0**
([findings-schema-1.0.json](findings-schema-1.0.json)). The
`schema_version` field is emitted since v0.13.0; its absence
means a pre-1.0 emission of the same shape. Consumers display
and aggregate findings; they never upgrade severity or
verification state, and nothing auto-approves on model output
alone (severity caps and verification states are applied
pre-emission by Repo A).

## Not contracted

- `localci diff --json` — unversioned; do not build on its
  shape.
- `localci serve` internals and webhook payloads beyond the
  documented GitLab/GitHub event handling in
  [SERVE.md](SERVE.md).
- Human-readable terminal output of any command (wording may
  change in minor releases; exit codes will not).

## Exit codes (all commands)

`0` success / no differences · `1` differences or findings at
or above the gate · `2` usage or I/O error. `run`/`replay`
pass the container command's exit code through unchanged.
