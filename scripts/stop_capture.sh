#!/usr/bin/env bash
# =============================================================================
# stop_capture.sh
# Purpose: Gracefully stop background capture processes started by
#          start_capture.sh. Reads PIDs from the session file.
#          NEVER deletes capture files.
#
# Usage:   sudo bash scripts/stop_capture.sh
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
CAPTURES_DIR="$PROJECT_ROOT/captures"
SESSION_FILE="$CAPTURES_DIR/.last_session"

info() { echo "[$(date '+%H:%M:%S')] $*"; }
die()  { echo "[ERROR] $*" >&2; exit 1; }

echo "================================================================"
echo " IoT Camera Packet Analysis — Stop Capture"
echo "================================================================"
echo ""

# --- Load session ---
if [[ ! -f "$SESSION_FILE" ]]; then
    die "No session file found at $SESSION_FILE — no active session to stop."
fi

# shellcheck disable=SC1090
source "$SESSION_FILE"

info "Session timestamp : $TIMESTAMP"
info "Full capture      : $FULL_CAPTURE"
info "Filtered capture  : $FILTERED_CAPTURE"
info "PIDs to stop      : $FULL_PID  $FILTERED_PID"
echo ""

# --- Stop processes ---
STOPPED=0
for PID in "$FULL_PID" "$FILTERED_PID"; do
    if kill -0 "$PID" 2>/dev/null; then
        info "Sending SIGINT to PID $PID..."
        kill -INT "$PID" 2>/dev/null || true
        # Give it a moment to flush buffers
        sleep 2
        if kill -0 "$PID" 2>/dev/null; then
            info "Process $PID still running — sending SIGTERM..."
            kill -TERM "$PID" 2>/dev/null || true
            sleep 1
        fi
        info "PID $PID stopped."
        STOPPED=$((STOPPED + 1))
    else
        info "PID $PID is not running (may have already finished)."
    fi
done

# --- Verify files and fix permissions so analyze script can read without sudo ---
echo ""
info "Checking capture files..."
for FILE in "$FULL_CAPTURE" "$FILTERED_CAPTURE"; do
    if [[ -f "$FILE" ]]; then
        SIZE=$(du -sh "$FILE" | awk '{print $1}')
        chmod 644 "$FILE"
        info "Saved: $FILE  ($SIZE)"
    else
        info "WARNING: Expected file not found: $FILE"
    fi
done

# --- Clean up PID file (but NOT capture files) ---
[[ -f "$PID_FILE" ]] && rm -f "$PID_FILE"
rm -f "$SESSION_FILE"

echo ""
echo "================================================================"
info "Capture session $TIMESTAMP complete."
echo ""
echo "  Next step:"
echo "    python3 scripts/analyze_capture.py --file $FILTERED_CAPTURE"
echo "================================================================"
