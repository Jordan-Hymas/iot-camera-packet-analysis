#!/usr/bin/env bash
# =============================================================================
# check_env.sh
# Purpose: Verify that all required tools and interfaces are available before
#          starting a capture session.
# Usage:   bash scripts/check_env.sh
# =============================================================================

set -euo pipefail

IFACE="en0"
REQUIRED_TOOLS=("tshark" "tcpdump" "nmap" "python3")
OPTIONAL_TOOLS=("wireshark")

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

pass()  { echo -e "${GREEN}[PASS]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
fail()  { echo -e "${RED}[FAIL]${NC}  $*"; }
info()  { echo -e "       $*"; }

echo "================================================================"
echo " IoT Camera Packet Analysis — Environment Check"
echo " Host: $(hostname)   Date: $(date)"
echo "================================================================"
echo ""

# --- Operating System ---
echo "==> Operating System"
if [[ "$(uname -s)" == "Darwin" ]]; then
    pass "macOS detected: $(sw_vers -productVersion)"
else
    warn "Non-macOS system: $(uname -s) — scripts are written for macOS/en0"
fi
echo ""

# --- Required tools ---
echo "==> Required Tools"
MISSING_REQUIRED=()
for tool in "${REQUIRED_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        pass "$tool found at $(command -v "$tool")"
    else
        fail "$tool NOT found"
        MISSING_REQUIRED+=("$tool")
    fi
done
echo ""

# --- Optional tools ---
echo "==> Optional Tools"
for tool in "${OPTIONAL_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        pass "$tool found at $(command -v "$tool")"
    else
        warn "$tool not found (optional — GUI analysis only)"
    fi
done
echo ""

# --- Preferred parser ---
echo "==> Preferred Parser"
if command -v tshark &>/dev/null; then
    pass "tshark is available — will use tshark for analysis"
    info "Version: $(tshark --version 2>&1 | head -1)"
elif command -v tcpdump &>/dev/null; then
    warn "tshark not found — will fall back to tcpdump for capture"
    warn "analyze_capture.py requires tshark for full analysis"
else
    fail "Neither tshark nor tcpdump found — cannot capture"
fi
echo ""

# --- Network interface ---
echo "==> Interface: $IFACE"
if ifconfig "$IFACE" &>/dev/null; then
    STATUS=$(ifconfig "$IFACE" | grep -E "status:|flags=" | head -1)
    INET=$(ifconfig "$IFACE" | grep "inet " | awk '{print $2}')
    if [[ -n "$INET" ]]; then
        pass "$IFACE is up with IP: $INET"
    else
        warn "$IFACE is up but has no IPv4 address assigned"
    fi
    info "$STATUS"
else
    fail "Interface $IFACE not found — check your interface name"
fi
echo ""

# --- Python3 dependencies ---
echo "==> Python3 Modules"
if command -v python3 &>/dev/null; then
    for mod in json subprocess datetime argparse pathlib; do
        python3 -c "import $mod" 2>/dev/null \
            && pass "python3 module: $mod" \
            || fail "python3 module missing: $mod"
    done
else
    fail "python3 not found"
fi
echo ""

# --- Project directory structure ---
echo "==> Project Structure"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
for dir in captures analysis scripts output; do
    if [[ -d "$PROJECT_ROOT/$dir" ]]; then
        pass "Directory exists: $dir/"
    else
        fail "Directory missing: $dir/ (run from project root)"
    fi
done
echo ""

# --- Capture permissions (macOS) ---
echo "==> Capture Permissions"
if [[ "$(uname -s)" == "Darwin" ]]; then
    # tshark on macOS typically requires sudo or the user to be in the 'access_bpf' group
    if groups | grep -q "access_bpf"; then
        pass "User is in access_bpf group — no sudo needed for capture"
    else
        warn "User is NOT in access_bpf group"
        warn "You will likely need: sudo bash scripts/start_capture.sh"
        warn "Or add yourself: sudo dseditgroup -o edit -a \$USER -t user access_bpf"
    fi
fi
echo ""

# --- Summary ---
echo "================================================================"
if [[ ${#MISSING_REQUIRED[@]} -eq 0 ]]; then
    pass "All required tools present. Environment looks good."
    echo ""
    echo "  Install suggestions if anything was missing:"
    echo "    brew install wireshark     # installs tshark + wireshark"
    echo "    brew install nmap"
else
    fail "Missing required tools: ${MISSING_REQUIRED[*]}"
    echo ""
    echo "  Install with Homebrew:"
    echo "    brew install wireshark nmap"
fi
echo "================================================================"
