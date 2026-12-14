#!/usr/bin/env bash
# Verify `localci capture` on a real Mac.
#
# The macOS code paths (memory via sysctl, OS release via sw_vers)
# have only ever been verified on Linux. Run this on a Mac:
#
#   bash scripts/verify-macos.sh
#
# It builds from source, captures a fingerprint, and checks the
# fields a Mac must get right. Paste the output (or any failure)
# into the macOS good-first-issue, or fix it if it is small.
set -euo pipefail
cd "$(dirname "$0")/.."
# Private temp dir (mktemp) instead of predictable /tmp paths.
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
go build -o "$TMP/localci" .
echo "== capture =="
"$TMP/localci" capture -o "$TMP/localci-macos.json"
cat "$TMP/localci-macos.json"
echo "== checks =="
LOCALCI_MACOS_JSON="$TMP/localci-macos.json" python3 - <<'PY'
import json, os, sys
with open(os.environ["LOCALCI_MACOS_JSON"]) as f:
    fp = json.load(f)
checks = [
    ("os == darwin", fp.get("os") == "darwin"),
    ("memory_mb sane (>0)", isinstance(fp.get("memory_mb"), int) and fp["memory_mb"] > 0),
    ("os_release looks like macOS", str(fp.get("os_release", "")).startswith("macos ")),
    ("go runtime recorded", bool(fp.get("runtimes", {}).get("go"))),
    ("case_sensitive is a bool", isinstance(fp.get("case_sensitive"), bool)),
]
ok = True
for name, passed in checks:
    print(("PASS " if passed else "FAIL ") + name)
    ok = ok and passed
sys.exit(0 if ok else 1)
PY
echo "macOS verify: done — paste the capture above into the issue if anything failed."
