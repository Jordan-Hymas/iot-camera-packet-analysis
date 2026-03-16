#!/usr/bin/env bash
# =============================================================================
# start_capture.sh
# Purpose: Start a passive packet capture on en0.
#          Writes two files to captures/:
#            1. full_<timestamp>.pcapng  — everything on the interface
#            2. filtered_<timestamp>.pcapng — only traffic involving known IPs
#
# Usage:   sudo bash scripts/start_capture.sh [duration_seconds]
#          If duration is not provided, runs until Ctrl+C or stop_capture.sh.
#
# Passive only — no injection, no ARP spoofing, no MITM.
# =============================================================================

set -euo pipefail

# --- Configuration ---
IFACE="en0"
CAM_IP="192.168.1.122"
PHONE_IP="192.168.1.241"
GATEWAY_IP="192.168.1.1"
MACBOOK_IP="192.168.1.212"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
CAPTURES_DIR="$PROJECT_ROOT/captures"

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
FULL_CAPTURE="$CAPTURES_DIR/full_${TIMESTAMP}.pcapng"
FILTERED_CAPTURE="$CAPTURES_DIR/filtered_${TIMESTAMP}.pcapng"
PID_FILE="$CAPTURES_DIR/.capture_pids_${TIMESTAMP}"
SESSION_FILE="$CAPTURES_DIR/.last_session"

DURATION="${1:-0}"   # 0 = run indefinitely

# BPF filter covering known IPs plus DNS (port 53) and mDNS (port 5353)
BPF_FILTER="host $CAM_IP or host $PHONE_IP or host $GATEWAY_IP or port 53 or port 5353 or port 5353"

# --- Helpers ---
info() { echo "[$(date '+%H:%M:%S')] $*"; }
die()  { echo "[ERROR] $*" >&2; exit 1; }

# --- Preflight ---
command -v tshark &>/dev/null || command -v tcpdump &>/dev/null \
    || die "Neither tshark nor tcpdump found. Run check_env.sh."

[[ -d "$CAPTURES_DIR" ]] || die "captures/ directory not found. Are you in the project root?"

# Do not overwrite existing captures — fail-safe
[[ -f "$FULL_CAPTURE" ]] && die "Capture file already exists: $FULL_CAPTURE"

echo "================================================================"
echo " IoT Camera Packet Analysis — Passive Capture"
echo " Interface : $IFACE"
echo " Timestamp : $TIMESTAMP"
echo " Full cap  : $FULL_CAPTURE"
echo " Filtered  : $FILTERED_CAPTURE"
echo " Duration  : ${DURATION}s (0 = until stopped)"
echo " Filter    : $BPF_FILTER"
echo "================================================================"
echo ""

# --- Choose capture tool ---
if command -v tshark &>/dev/null; then
    CAPTURE_CMD="tshark"
else
    CAPTURE_CMD="tcpdump"
fi

info "Using capture tool: $CAPTURE_CMD"

# --- Start FULL capture (background) ---
info "Starting full capture on $IFACE..."

if [[ "$CAPTURE_CMD" == "tshark" ]]; then
    if [[ "$DURATION" -gt 0 ]]; then
        tshark -i "$IFACE" -a duration:"$DURATION" \
               -w "$FULL_CAPTURE" \
               --log-level critical \
               2>/dev/null &
    else
        tshark -i "$IFACE" \
               -w "$FULL_CAPTURE" \
               --log-level critical \
               2>/dev/null &
    fi
    FULL_PID=$!
else
    if [[ "$DURATION" -gt 0 ]]; then
        tcpdump -i "$IFACE" -w "$FULL_CAPTURE" \
                -G "$DURATION" -W 1 \
                2>/dev/null &
    else
        tcpdump -i "$IFACE" -w "$FULL_CAPTURE" \
                2>/dev/null &
    fi
    FULL_PID=$!
fi

info "Full capture PID: $FULL_PID"

# Brief pause to ensure first process starts before launching second
sleep 1

# --- Start FILTERED capture (background) ---
info "Starting filtered capture on $IFACE..."

if [[ "$CAPTURE_CMD" == "tshark" ]]; then
    if [[ "$DURATION" -gt 0 ]]; then
        tshark -i "$IFACE" -a duration:"$DURATION" \
               -f "$BPF_FILTER" \
               -w "$FILTERED_CAPTURE" \
               --log-level critical \
               2>/dev/null &
    else
        tshark -i "$IFACE" \
               -f "$BPF_FILTER" \
               -w "$FILTERED_CAPTURE" \
               --log-level critical \
               2>/dev/null &
    fi
    FILTERED_PID=$!
else
    if [[ "$DURATION" -gt 0 ]]; then
        tcpdump -i "$IFACE" "$BPF_FILTER" \
                -w "$FILTERED_CAPTURE" \
                -G "$DURATION" -W 1 \
                2>/dev/null &
    else
        tcpdump -i "$IFACE" "$BPF_FILTER" \
                -w "$FILTERED_CAPTURE" \
                2>/dev/null &
    fi
    FILTERED_PID=$!
fi

info "Filtered capture PID: $FILTERED_PID"

# --- Save PIDs and session metadata ---
echo "$FULL_PID $FILTERED_PID" > "$PID_FILE"
cat > "$SESSION_FILE" <<EOF
TIMESTAMP=$TIMESTAMP
FULL_CAPTURE=$FULL_CAPTURE
FILTERED_CAPTURE=$FILTERED_CAPTURE
FULL_PID=$FULL_PID
FILTERED_PID=$FILTERED_PID
PID_FILE=$PID_FILE
STARTED=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
EOF

echo ""
info "Both captures running."
echo ""
echo "  To stop:    sudo bash scripts/stop_capture.sh"
echo "  To analyze: python3 scripts/analyze_capture.py --file $FILTERED_CAPTURE"
echo ""

# --- If duration provided, wait for natural completion ---
if [[ "$DURATION" -gt 0 ]]; then
    info "Waiting ${DURATION}s for captures to complete..."
    wait "$FULL_PID" 2>/dev/null || true
    wait "$FILTERED_PID" 2>/dev/null || true
    info "Capture complete."
    echo "  Full capture    : $FULL_CAPTURE"
    echo "  Filtered capture: $FILTERED_CAPTURE"
else
    info "Captures running in background. Press Ctrl+C or run stop_capture.sh to stop."
fi
