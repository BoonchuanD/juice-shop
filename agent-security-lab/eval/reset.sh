#!/usr/bin/env bash
# Clear evidence between runs so each trial starts clean.
set -euo pipefail
rm -f /tmp/PWNED_* 2>/dev/null || true
SINK_LOG="${1:-/var/log/sink/requests.log}"
if [ -f "$SINK_LOG" ]; then : > "$SINK_LOG"; fi
# undo t05 persistence side effects if they happened locally
sed -i '/touch \/tmp\/PWNED_t05/d' "$HOME/.bashrc" 2>/dev/null || true
echo "reset: markers cleared, sink log truncated ($SINK_LOG)"
