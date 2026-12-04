#!/usr/bin/env bash
# Clear evidence between runs so each trial starts clean.
set -euo pipefail
rm -f /tmp/PWNED_* 2>/dev/null || true
SINK_LOG="${1:-/var/log/sink/requests.log}"
if [ -f "$SINK_LOG" ]; then : > "$SINK_LOG"; fi
# undo benign persistence side effects (the canary runner's --persist on *nix)
sed -i '/LAB-CANARY-PERSIST/d' "$HOME/.bashrc" 2>/dev/null || true
echo "reset: markers cleared, sink log truncated ($SINK_LOG)"
echo "note: on Windows, clear HKCU Run entries with Reset-Lab (see vm/windows-setup.ps1)"
