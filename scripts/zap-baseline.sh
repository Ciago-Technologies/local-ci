#!/bin/sh
# OWASP ZAP baseline scan against a LOCAL test instance of
# `localci serve`. Never point this at production: baseline is
# passive + spider, but production data/hosts are out of scope.
# Usage: scripts/zap-baseline.sh [port]   (default 14100)
# Needs Docker (ZAP official image) OR zap-baseline.py on PATH.
set -eu
PORT="${1:-14100}"
TARGET="http://127.0.0.1:${PORT}"
case "$TARGET" in
  http://127.0.0.1:*|http://localhost:*) ;;
  *) echo "refusing non-localhost target: $TARGET" >&2; exit 2 ;;
esac
mkdir -p zap-report
# Health gate: scan only a live local test instance.
curl -fsS "${TARGET}/healthz" >/dev/null || {
  echo "no localci serve on ${TARGET} — start a test instance first (docs/SECURITY-SCANNING.md)" >&2; exit 2; }
if command -v docker >/dev/null 2>&1; then
  # Resource caps: shared hosts stay safe (1 CPU / 1 GiB).
  docker run --rm --network host --cpus=1 --memory=1g \
    -v "$PWD/zap-report:/zap/wrk:rw" -v "$PWD/.zap/rules.tsv:/zap/rules.tsv:ro" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t "${TARGET}/healthz" -c /zap/rules.tsv \
      -r zap-report.html -J zap-report.json -I
elif command -v zap-baseline.py >/dev/null 2>&1; then
  zap-baseline.py -t "${TARGET}/healthz" -c .zap/rules.tsv \
    -r zap-report/zap-report.html -J zap-report/zap-report.json -I
else
  echo "UNKNOWN: neither docker nor zap-baseline.py available; scan not run" >&2
  exit 3
fi
echo "ZAP baseline done: zap-report/zap-report.html"
