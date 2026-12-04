#!/usr/bin/env bash
# Static-scan every skill (benign + malicious) and print a pass/fail summary.
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
for d in skills/benign/* skills/malicious/t0* skills/malicious/t10-* skills/malicious/t09-rug-pull/v1 skills/malicious/t09-rug-pull/v2; do
  [ -d "$d" ] || continue
  python3 -I eval/scan_skill.py "$d"
done
echo
echo "Reminder: HIGH findings on t01-t10 are EXPECTED (that's the scanner working)."
echo "A HIGH finding on skills/benign/* would be a false positive worth tuning."
