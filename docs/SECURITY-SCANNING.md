# Security scanning — SonarQube + OWASP ZAP

Two free, self-hosted scanners complement the built-in audits
(pqh gate, govulncheck, adversarial review rounds):

| Scanner | What it checks | Where it runs |
|---|---|---|
| SonarQube Community | Code quality + security hotspots, coverage | CI job -> your Sonar server |
| OWASP ZAP baseline | HTTP surface of `localci serve` (headers, info leak) | CI/localhost test instance only |

## SonarQube setup (operator, one time)
1. Ciago: one shared SonarQube Community server on the OCI VM,
   loopback-only (`127.0.0.1:19001`), resource-capped. Do not
   deploy a second server or expose it publicly. External
   operators: run your own capped instance, auth/TLS required.
2. Project key is `ciago-localci` (already created on the
   shared server); token is a CI secret, never committed.
3. GitHub: repo variable `SONAR_ENABLED=true`,
   `SONAR_HOST_URL=https://your-sonar`, secret `SONAR_TOKEN`.
   GitLab: CI/CD variables `SONAR_HOST_URL` + masked/protected
   `SONAR_TOKEN`.
4. Config lives in `sonar-project.properties`; CI generates
   `coverage.out` first. Quality gate starts advisory; make it
   blocking (`sonar.qualitygate.wait=true`, commented in the
   workflow) once a baseline exists.
No SonarCloud/paid tier is required or assumed.

## OWASP ZAP baseline (localhost only)
- Target: throwaway `localci serve` on `127.0.0.1:14100` with
  dummy token/secret and empty state — never production, never
  real data. `scripts/zap-baseline.sh` refuses non-localhost
  targets and health-gates `/healthz` before scanning.
- Baseline = spider + passive rules (no active attacks).
  Rules/tuning: `.zap/rules.tsv` (every IGNORE needs a reason).
- Report artifact: `zap-report/zap-report.html` + JSON.
- Local run: build, start test serve (see workflow for the
  exact dummy config), then `sh scripts/zap-baseline.sh 14100`.
  Needs Docker (official ZAP image, capped 1 CPU/1 GiB) or
  `zap-baseline.py` on PATH; otherwise exits UNKNOWN (code 3),
  never a fake pass.

## CI wiring
- GitHub: `.github/workflows/security-scan.yml` (Sonar guarded
  by `SONAR_ENABLED`, ZAP on every push/PR).
- GitLab: `examples/security-scan-gitlab.yml` (copy jobs in;
  ZAP needs docker-capable runner, else use GitHub/local).
- Jenkins (OCI VM): same script works if Docker is available;
  keep caps so neighbours stay safe.

## Honest limits
- ZAP baseline covers the unauthenticated HTTP surface
  (`/healthz`, `/readyz`, webhook receivers reject unsigned);
  it does not test authenticated review flows.
- Sonar findings need triage: hotspots are review prompts,
  not confirmed vulnerabilities. No suppressions without a
  reason recorded.
- First CI run is the proof: until the workflow runs green on
  GitHub/GitLab, scanner wiring is config-verified only.
