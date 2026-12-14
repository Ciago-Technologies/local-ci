# LocalCI on GitLab CI

LocalCI is a plain Go binary — nothing about `capture` and `diff`
is GitHub-specific. The GitHub Action (`action.yml`) is GitHub-only,
but the same check runs on GitLab with a few lines of YAML.
See [examples/gitlab-ci.yml](../examples/gitlab-ci.yml).

## Setup

1. On your laptop, capture a baseline and commit it:

   ```sh
   localci capture -o .localci/local.json
   git add .localci/local.json && git commit -m "Add LocalCI baseline"
   ```

2. Copy `examples/gitlab-ci.yml` to `.gitlab-ci.yml` in your repo.
   The job downloads the current LocalCI release binary from the
   GitLab package registry, captures in CI, and diffs against the
   baseline. It fails the pipeline when differences are found.
   (Installing with `go install github.com/Ciago-Technologies/local-ci@latest`
   also works, but `@latest` resolves via GitHub tags, which
   currently lag the GitLab releases — v0.7.4 vs v0.11.1 — so the
   example pins the release binary, checksum-verified, via the
   `LOCALCI_VERSION` variable at the top of the job.)

3. Workflow-aware filtering works the same way. The example
   guards the flag — it passes `--workflows .github/workflows`
   only when that directory exists, and otherwise shows every
   difference. (An explicit `--workflows` pointing at a missing
   directory is an error, exit 2: you asked for filtering, so
   silently showing everything would mislead.) Point it at any
   directory of workflow YAML if your workflows live elsewhere.

4. For the MR comment, create a project access token with the `api`
   scope (Settings → Access Tokens, role Reporter or higher) and
   store it as a masked CI/CD variable named `LOCALCI_GITLAB_TOKEN`.
   This step is required: verified live on 2026-12-02, a plain
   `CI_JOB_TOKEN` gets HTTP 401 from the MR notes endpoint — GitLab
   job tokens cannot create MR notes. Without the variable the
   script falls back to `CI_JOB_TOKEN`, attempts the post, and
   prints the 401 — best-effort: the job still fails on
   differences and the diff stays in the job log; only the MR
   comment is missing.

## Differences from the GitHub Action

| Feature | GitHub Action | GitLab (this file) |
|---|---|---|
| Capture + diff | yes | yes |
| Workflow-aware filtering | yes (`workflows-dir`) | yes (`--workflows`) |
| Matrix baselines | yes (`baseline-dir`) | yes (`--baseline-dir`) |
| PR comment with the diff | yes | yes — MR note via the GitLab API (`scripts/post-gitlab-mr.py`); needs a `LOCALCI_GITLAB_TOKEN` project token (job tokens get 401); best-effort, diff stays in the job log if posting fails |
| Fingerprints as artifacts | yes | yes (`ci.json`, `localci-diff.txt`, `localci-diff.md`) |
| Fail the check on diff | yes (`fail-on-diff`) | yes — the job exits 1 |

The MR comment is presentation, not detection. The diff itself, including
severity and fix suggestions, is identical — it's the same binary.

## Matrix builds

GitLab `parallel:matrix` works with `--baseline-dir` the same way
the Action does: capture one baseline per cell
(`.localci/ubuntu-node20.json`, …) and the diff picks the
best-scoring baseline for each job's environment (an OS mismatch
disqualifies a candidate when a same-OS candidate exists).

## `localci run` on GitLab

`localci run` is a local tool (it needs Docker on your machine).
It doesn't run in GitLab CI — reproduce the failing step on your
laptop with `localci run --workflow … --job … --step …` instead.
See [RUN.md](RUN.md).
