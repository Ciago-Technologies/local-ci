# Running a failing step locally — `localci run`

`localci diff` tells you *what* differs between your laptop and CI.
`localci run` lets you *reproduce* the failure: it runs one command
in a Docker container that matches the CI environment, with your repo
mounted at `/work`.

It is deliberately not a CI runner. One command, one container, no
workflow engine, no `act` clone — services start only when you
pass `--service` (below). If you need the whole pipeline, use
`act`.

## Requirements

Docker. That's it — `localci run` shells out to the `docker` CLI.
Without Docker it fails with install guidance, and `--dry-run`
still shows the exact command that would run.

## Usage

```sh
# Run any command in the CI-matching container:
localci run -- npm test

# Pick the image explicitly:
localci run --image node:20 -- npm test

# Run one workflow step's run: script, in the container matching
# that job's runs-on label:
localci run --workflow .github/workflows/ci.yml --job test --step Test
```

## How the image is picked

In order, first match wins:

1. `--image` flag
2. CI fingerprint's runner image — `localci run --fingerprint ci.json ...`
   maps e.g. `ubuntu24/20251123.1` to `ubuntu:24.04`
3. CI fingerprint's Dockerfile image (the repo's `FROM` line)
4. The local repo's Dockerfile `FROM` line
5. The workflow job's `runs-on` label — `ubuntu-latest` → `ubuntu:24.04`
6. Default: `ubuntu:24.04`

macOS and Windows runners cannot run in Docker — `localci run`
refuses them and tells you to pass a Linux image with `--image`.
A fingerprint captured on a non-Linux platform is likewise an
error (`only Linux fingerprints can run in a Docker container`),
never a silent substitution of a Linux image.

## What runs, and what doesn't

- The repo directory (or `--dir`) is mounted **read-write** at
  `/work` (a warning says so on every run); the command runs
  there as your user id, so files it creates stay yours — and it
  can modify your working tree, exactly like running it locally.
  Use `--dry-run` to preview.
- Runs carry resource limits (pids/memory/CPU) and a timeout
  (`--timeout`, default 2h; the container is removed on expiry)
  so a runaway job cannot take the host down. Fix-verification
  of model suggestions runs hardened instead: no network,
  `--cap-drop ALL`, `no-new-privileges`, tighter limits, the
  image entrypoint overridden with the shell, and the PR head's
  Dockerfile never chooses the image.
- The command's exit code is passed through: 0 on success, the
  container's code on failure. `localci run` itself exits 2 for
  its own errors (no Docker, bad flags, missing step, Docker
  infrastructure failures). Note the documented ambiguity: a
  container command that itself exits 2 is indistinguishable
  from a LocalCI usage/infrastructure error by exit code alone —
  check stderr, which names LocalCI's own errors
  (`localci run: …`).
- Workflow step scripts run with `bash -e` when the image has
  bash, else `sh -e` (probed at run time; an explicit workflow
  `shell: bash`/`sh` is honoured, other shells are an error).
  A failing line fails the step, like CI.
- `docker run --rm` — the container is removed when it exits.

## Env vars and secrets

By default, **no** host env vars are passed into the container.
Pass them explicitly, and only the ones the command needs:

```sh
localci run --env NODE_ENV=test --env STRIPE_KEY -- npm test
```

- `--env NAME` takes the value from your shell's environment.
- `--env NAME=VALUE` sets it directly.
- Values are never printed and never ride in the docker argv
  (visible in `ps`): only bare `-e NAME` flags are passed, with
  values supplied through the docker client's environment.
  `--dry-run` shows the bare names. The same applies to service
  env; the service spec actually applied (env names, ports,
  health command — never values) is printed before it starts.

When running a workflow step, its literal `env:` values are passed
through. Values containing `${{ ... }}` expressions (secrets,
contexts) are skipped with a warning — LocalCI cannot resolve them
and never guesses. Pass them yourself with `--env`.

## Services

Job `services:` (e.g. `postgres:16`) are not started by default —
`localci run` warns and leaves them to you. Pass `--service` to
start them detached first:

```sh
localci run --service postgres:16 --workflow .github/workflows/ci.yml --job test --step Test
# service: docker run -d --name localci-postgres postgres:16
# services are left running — stop them with: docker rm -f localci-postgres
```

`--service` is repeatable, and accepts `name=image` (`--service db=postgres:16`
starts `localci-db`). Services run on a shared user-defined
Docker network, `localci-net`, aliased by service name — the
step container joins the same network, so your command reaches
the database at `db:5432` (or `postgres:5432` for the unnamed
form), like CI service hostnames. Services are left running
after the step, so you can inspect the database — stop them
with the `docker rm -f` command printed at the end.

## What it won't do

- `uses:` steps — actions are code, not shell commands. `localci run`
  refuses them and names the action.
- Matrix jobs — pick one cell's workflow/job and run that.

## Checking what it would run

```sh
localci run --dry-run --workflow .github/workflows/ci.yml --job test --step Test
# image: ubuntu:24.04 (from runs-on ubuntu-latest)
# docker run --rm -v /home/you/repo:/work -w /work --user 1000:1000 -e 'NODE_ENV=***' ubuntu:24.04 bash -e -c 'npm test'
# shell: bash -e if the image has bash, else sh -e (probed at run time)
```

A dry run executes nothing, records nothing in history, and
exits 0. Combined with `--cache`, it also prints the cache
state — whether a real run would hit (replaying the stored
exit code without executing) or miss (executing and caching
the outcome) — and still exits 0 without restoring artifacts.

## Structured errors for automation (`--error-json`)

Exit code 2 is overloaded by design history: usage errors,
Docker infrastructure failures, and a container legitimately
exiting 2 all surface as 2. For machine consumers, `run` and
`replay` accept `--error-json` (or `LOCALCI_ERROR_JSON=1`): on
failure, one final stderr line classifies it —

```
localci-error: {"schema_version":"1.0","kind":"executed_command_failed","exit_code":2,"command_exit_code":2,"message":"command exited 2"}
```

`kind` is `usage_error`, `infra_failure`, or
`executed_command_failed` (with `command_exit_code` carrying
the container's real exit code). Exit codes and all other
output are unchanged with or without the flag. Full contract:
[CONTRACTS.md](CONTRACTS.md).

## See also

- [ACTION.md](ACTION.md) — the GitHub Action (finds the diff in CI)
- [CONTRACTS.md](CONTRACTS.md) — binary invocation contract for automation
- [ROADMAP.md](ROADMAP.md) — Phase 6, the container run
