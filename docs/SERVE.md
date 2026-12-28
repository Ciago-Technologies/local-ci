# LocalCI Serve — always-on review service

`localci serve` reviews every merge request in your GitLab
group automatically: no per-repo CI job, no waiting for
pipelines, and `@localci` commands answered in seconds. It is
the same reviewer as CI mode (`localci review --pr`) running
as a small self-hosted service that GitLab webhooks trigger.

```
GitLab ──webhook──▶ localci serve ──▶ queue ──▶ review runner
   ▲                                                │
   └────────── inline comments + walkthrough ◀─────┘
```

## Quick start

1. **Build or download** the binary (GitLab releases carry
   `localci` for linux/darwin/windows).
2. **Create a GitLab token** for the service: a personal or
   project access token with the `api` scope. A dedicated bot
   user (e.g. `localci-bot`) keeps review comments clearly
   attributed; your own token works to start. (On GitLab Free,
   project access tokens are unavailable — use a personal
   token, but note the limit: when the token identity equals
   the MR author, walkthrough state cannot be trusted (the
   author could forge it), so the service ignores prior state
   and logs a warning; commands still work via service-side
   state. A dedicated bot token avoids this. `@localci`
   commands work either way: the service
   recognises its own output by markers, not by author, so a
   personal token whose identity equals the MR author still
   gets command replies.)
3. **Write `serve.yaml`** (see `examples/serve.yaml`):

   ```yaml
   listen: 127.0.0.1:4100
   public_url: https://localci.example.com
   state_dir: /var/lib/localci-serve
   gitlab:
     token_env: LOCALCI_GITLAB_TOKEN
   projects:
     - path: my-group/my-project
   provider:
     mode: none        # deterministic + context only; or "service" with a model below
   ```

4. **Set the secrets in the environment** (never in the file):

   ```bash
   export LOCALCI_GITLAB_TOKEN=glpat-...
   export LOCALCI_WEBHOOK_SECRET=$(openssl rand -hex 32)
   ```

5. **Check the setup**, then run it:

   ```bash
   localci serve --config serve.yaml --check
   localci serve --config serve.yaml
   ```

6. **Expose it over HTTPS** (reverse proxy examples below) and
   **register the webhook** in GitLab: project
   **Settings → Webhooks → Add new webhook**:
   - URL: `https://localci.example.com/webhook/gitlab`
   - Secret token: the same value as `LOCALCI_WEBHOOK_SECRET`
   - Triggers: **Merge request events**, **Comments**
   - SSL verification: on

   The same webhook can be created via API (one per project;
   group webhooks need GitLab Premium/Ultimate — on Free,
   register a project webhook per allowlisted project):

   ```bash
   curl --request POST --header "PRIVATE-TOKEN: $TOKEN" \
     "https://gitlab.com/api/v4/projects/<project-id>/hooks" \
     --data "url=https://localci.example.com/webhook/gitlab" \
     --data "token=$LOCALCI_WEBHOOK_SECRET" \
     --data "merge_requests_events=true" \
     --data "note_events=true" \
     --data "enable_ssl_verification=true"
   ```

7. Open an MR. The review appears as inline discussions plus
   a walkthrough comment — no CI job involved.

## What the service does per MR

- **Review on open/update** — deterministic rules + linters,
  cross-file checks, repo-context retrieval, model pass (when
  configured), evidence checks, adversarial verification,
  pre-merge checks, inline suggestions, walkthrough, review
  state. Re-reviews are incremental; findings that vanish are
  resolved, never duplicated.
- **Instant commands** — `@localci review`, `explain <id>`,
  `fix <id>`, `dismiss <id> [note]`, and `docstring` (posts
  doc-comment suggestions for changed exported symbols that
  lack them). Only the MR author may drive commands; system
  notes and the service's own comments never trigger.
- **Linked-issue context** — issues referenced in the MR
  title/description/commits (`#45`, `Closes #45`,
  `group/project#12`, issue URLs) are fetched (same project
  only, max 3) and included as quoted requirements so findings
  can judge whether the change does what the issue asked.
- **Warm index + learnings** — each project keeps a working
  copy with an incrementally refreshed repo index; dismissals
  are recorded in the service learnings store and apply to
  future reviews of that project.
- **Failure notes** — if a review fails, the MR gets one note
  saying so (per head SHA), never silence and never spam.

## Configuration reference

| Field | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:4100` | HTTP listen address (put a TLS reverse proxy in front) |
| `public_url` | — | informational; used in logs/docs |
| `state_dir` | `./localci-state` | mirrors, working copies, MR state, learnings |
| `webhook_secret_env` | `LOCALCI_WEBHOOK_SECRET` | env var holding the webhook secret |
| `gitlab.api_base` | `https://gitlab.com/api/v4` | GitLab API base (self-hosted GitLab works) |
| `gitlab.web_base` | `https://gitlab.com` | web/clone base |
| `gitlab.token_env` | `LOCALCI_GITLAB_TOKEN` | env var holding the API token |
| `projects[].path` | required | allowlisted `group/project` paths (subgroups allowed) |
| `projects[].clone_url` | derived | clone URL override (https, loopback http, `file://`, or a local path; no embedded credentials, `ext::`/ssh transports refused; the GitLab token is sent only to the configured GitLab host) |
| `provider.mode` | see below | `none` \| `service` \| `repo` |
| `provider.base_url/model/api_key_env/tier/embeddings_model` | — | service-mode model (OpenAI-compatible; Ollama works) |
| `concurrency` | `2` | global review-job cap (jobs for one project always serialise — its MRs share a working copy; the pending queue is capped and excess webhooks get 503) |
| `review_timeout` | `10m` | per-job timeout |
| `docstrings` | `true` | allow `@localci docstring` |
| `verify_fixes` | `false` | verify fix suggestions (parse/vet + container tests; needs Docker) |

Environment overrides: `LOCALCI_SERVE_LISTEN`,
`LOCALCI_SERVE_STATE_DIR`.

### Provider modes

- **`none`** (default when no provider block): deterministic
  rules + linters + cross-file checks + repo context, no model
  calls. The service is fully useful this way.
- **`service`**: the operator's model (Ollama on the service
  host or a BYOK cloud endpoint) reviews every project. The
  operator's provider wins over repo config — a repo can never
  redirect model traffic or name a credential as the API key.
- **`repo`**: each repo's base-ref `.localci/review.yaml`
  provider (CI-mode behaviour). The base-ref trust rules still
  apply; the PR head's config is never trusted.

## Security model

The service reviews untrusted MR code. The v0.11.1 audit
rules apply throughout:

- **Webhook authentication**: `X-Gitlab-Token` compared in
  constant time; unauthenticated deliveries get 401 and queue
  nothing. Delivery UUIDs are deduplicated.
- **Allowlist**: events for non-allowlisted projects are
  acknowledged and ignored.
- **Base-ref trust**: review config and repo learnings load
  from the MR's base ref, never the MR head. A PR that edits
  `.localci/review.yaml` gets a walkthrough note saying the
  gate change was ignored.
- **SSRF policy**: provider and API URLs must be https
  (http only for loopback); model traffic uses the
  dial-time private-IP-blocking client with same-host
  redirects.
- **Secret redaction**: logs are structured JSON with every
  message/attribute passed through secret redaction plus a
  verbatim scrub of the configured secrets. The GitLab token
  reaches git via environment config (`GIT_CONFIG_*`), never
  argv — it is never written to git config, disk, or logs, and
  is sent only to https remotes on the configured GitLab host.
- **Webhook secret length**: secrets shorter than 16 characters
  are accepted for compatibility but warned about loudly at
  startup — use a long random secret (32+ chars).
- **State directories**: per-project state dirs use an injective
  percent-encoding of the project path. State written by older
  versions under the previous escaping is not migrated; mirrors
  re-clone and MR state rebuilds from the walkthrough marker.
- **Command authorisation**: only the MR author may run
  `@localci` commands (fail-closed when the author is
  unknown).
- **Subprocess hygiene**: git/linters run with scrubbed
  environments and timeouts; MR code is never executed by the
  review itself (fix verification, when enabled, runs tests
  in a container). Linters in PR/serve mode never load MR-head
  config: eslint runs with `--no-config-lookup` (a head
  `eslint.config.js` is JavaScript and would execute on load),
  ruff with `--isolated --no-fix`, and staticcheck /
  golangci-lint are skipped entirely (they load packages from
  the head tree, and golangci-lint can load config-named plugin
  `.so` files). gofmt still runs — it is a pure parser with no
  config. Trade-off, stated plainly: PR-mode eslint/ruff use
  default rules, not project rules, and Go linter findings
  come from the deterministic rule pack only.

## Deployment

### systemd (recommended)

`examples/localci-serve.service` runs the binary as a
dedicated user with CPU/memory caps — on a shared host the
caps guarantee reviews can never starve co-located services:

```ini
[Service]
ExecStart=/usr/local/bin/localci serve --config /etc/localci/serve.yaml
EnvironmentFile=/etc/localci/serve.env   # 0600: tokens + webhook secret
CPUQuota=50%
MemoryMax=512M
Restart=on-failure
```

### Reverse proxy

Nginx (see `examples/localci.nginx.conf`):

```nginx
server {
    listen 443 ssl;
    server_name localci.example.com;
    # ssl_certificate via certbot / your ACME client
    location / {
        proxy_pass http://127.0.0.1:4100;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

Caddy equivalent: `localci.example.com { reverse_proxy 127.0.0.1:4100 }`
(automatic HTTPS).

### State, backups, upgrades

State lives in `state_dir` (per-project mirrors, working
copies, MR state JSON, service learnings). Back it up like
any small service state; losing it only costs re-clones and
re-reviews (walkthrough markers in MRs carry posted-finding
state across restarts). Upgrades: replace the binary, restart
the unit — in-flight jobs finish on shutdown, queued jobs
re-fire on the next MR update.

### Health

`GET /healthz` → `{"status":"ok","pending":N,"inflight":N}`;
`GET /readyz` → ready when a token is configured. Point your
uptime monitor at `/healthz`. The HTTP listener starts before
any external call: the GitLab identity (reporting only) is
resolved asynchronously, so health answers even while GitLab
is slow or unreachable.

## GitHub activation (later)

The GitHub adapter (webhook HMAC verification, event parsing,
posting via the existing GitHub PR layer) is built and tested,
but **App registration is pending**: creating a GitHub App
needs a working org-owner account. When that is available:

1. Register a GitHub App (permissions: pull requests
   read/write, issues read/write, contents read; events:
   pull_request, issue_comment).
2. Install it on the org/repos to review.
3. Set `github.enabled: true` with the App's webhook secret
   and an installation token source, point the App webhook at
   `https://<host>/webhook/github`.

Until then, GitHub repos use CI mode (`localci review --pr`
in Actions) — same reviewer, pipeline-triggered.

## Limits (honest)

- Review quality depends on the model you configure; with
  `provider.mode: none` you get the deterministic layer only.
- One service instance serves its allowlisted projects
  (single-tenant self-host). State is namespaced per project,
  so a hosted multi-tenant variant remains possible.
- Fix verification's container stage needs Docker on the
  service host; without it, suggestions are marked
  unverified (parse/vet stages still run).
