#!/usr/bin/env bash
# =============================================================================
# scan_camera.sh
# Purpose: Passive reconnaissance of the suspected camera IP.
#          Performs ONLY:
#            1. Host discovery (ping probe)
#            2. TCP SYN port scan (common ports)
#            3. Service/version detection on open ports
#            4. OS fingerprint guess (best-effort, no exploitation)
#
# This script does NOT:
#   - Attempt any login or credential guessing
#   - Exploit any discovered service
#   - Modify or persist anything on the target
#   - Perform aggressive timing that constitutes a DoS
#
# Output:
#   output/ports_services.json       (updated with nmap findings)
#   output/nmap_<timestamp>.xml      (full nmap XML)
#   output/nmap_<timestamp>.txt      (human-readable nmap output)
#
# Usage:  bash scripts/scan_camera.sh [target_ip]
#         Defaults to 192.168.1.122 if no argument given.
# =============================================================================

set -euo pipefail

TARGET="${1:-192.168.1.122}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
OUTPUT_DIR="$PROJECT_ROOT/output"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
NMAP_XML="$OUTPUT_DIR/nmap_${TIMESTAMP}.xml"
NMAP_TXT="$OUTPUT_DIR/nmap_${TIMESTAMP}.txt"
JSON_OUT="$OUTPUT_DIR/ports_services.json"

info() { echo "[$(date '+%H:%M:%S')] $*"; }
die()  { echo "[ERROR] $*" >&2; exit 1; }

echo "================================================================"
echo " IoT Camera — Passive Recon Scan"
echo " Target    : $TARGET"
echo " Timestamp : $TIMESTAMP"
echo " Outputs   : $NMAP_XML"
echo "            $NMAP_TXT"
echo "================================================================"
echo ""
echo " SCOPE: This scan targets only the device at $TARGET."
echo "        Only authorized for devices you own on your lab network."
echo ""

# --- Preflight ---
command -v nmap &>/dev/null || die "nmap not found. Install with: brew install nmap"
[[ -d "$OUTPUT_DIR" ]] || die "output/ directory not found. Run from project root."

# --- Host discovery (ping probe only, no port scan yet) ---
info "Step 1/3: Host discovery for $TARGET..."
echo ""
echo "  Command: nmap -sn -PE --reason $TARGET"
echo ""
nmap -sn -PE --reason "$TARGET" 2>&1 | tee -a "$NMAP_TXT"
echo ""

# Check if host responded
HOST_UP=$(nmap -sn -PE "$TARGET" 2>/dev/null | grep -c "Host is up" || true)
if [[ "$HOST_UP" -eq 0 ]]; then
    info "WARNING: Host $TARGET did not respond to ping."
    info "It may be online with ICMP blocked. Proceeding with port scan anyway."
fi

# --- TCP port scan with service detection ---
# -sS  : SYN scan (requires root on macOS)
# -sV  : service version detection (intensity 2 = conservative)
# -O   : OS fingerprinting (best-effort, may require root)
# -p   : scan ports of interest for cameras + common services
#          20-25 (FTP/SSH/Telnet/SMTP), 53, 80, 443, 554 (RTSP), 1935 (RTMP),
#          3702 (WS-Discovery), 5000, 7080, 8000, 8080, 8443, 8554,
#          9000, 10000, 34567, 37777 (common Dahua), 49152-49160 (UPnP range)
# -T3  : normal timing (polite, not aggressive)
# --open: only report open ports
# No --script to avoid any intrusive NSE scripts
PORTS="20-25,53,80,443,554,1935,3702,5000,7080,8000,8080,8443,8554,9000,10000,34567,37777,49152-49160"

info "Step 2/3: TCP SYN scan + service detection on $TARGET..."
echo ""
echo "  Command: sudo nmap -sS -sV --version-intensity 2 -O -p $PORTS -T3 --open"
echo "           --reason -oX $NMAP_XML $TARGET"
echo ""

sudo nmap \
    -sS \
    -sV --version-intensity 2 \
    -O \
    -p "$PORTS" \
    -T3 \
    --open \
    --reason \
    -oX "$NMAP_XML" \
    "$TARGET" 2>&1 | tee -a "$NMAP_TXT"

echo ""
info "Step 3/3: Converting results to JSON..."

# --- Parse XML to JSON using Python ---
python3 - "$NMAP_XML" "$JSON_OUT" "$TARGET" "$TIMESTAMP" <<'PYEOF'
import sys, json, xml.etree.ElementTree as ET
from datetime import datetime, timezone

xml_file, json_out, target, ts = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

try:
    tree = ET.parse(xml_file)
    root = tree.getroot()
except Exception as e:
    print(f"  [WARN] Could not parse XML: {e}")
    sys.exit(0)

PROTOCOL_PORT_MAP = {
    80: "HTTP", 443: "HTTPS", 554: "RTSP", 8554: "RTSP-alt",
    1935: "RTMP", 8080: "HTTP-alt", 8443: "HTTPS-alt", 5353: "mDNS",
    1900: "SSDP/UPnP", 3702: "WS-Discovery (ONVIF)", 10000: "ONVIF-RTP-possible",
    123: "NTP", 53: "DNS", 37020: "ONVIF-discovery", 34567: "DVR-HTTP (probable Dahua)",
    37777: "DVR-proprietary (probable Dahua)", 7080: "RTSP-alt-2",
}

result = {
    "scan_target": target,
    "scan_timestamp": ts,
    "generated_at": datetime.now(tz=timezone.utc).isoformat(),
    "hosts": []
}

for host in root.findall("host"):
    status = host.find("status")
    addr_el = host.find("address[@addrtype='ipv4']")
    if addr_el is None:
        continue
    ip = addr_el.get("addr", "unknown")

    host_data = {
        "ip": ip,
        "status": status.get("state") if status is not None else "unknown",
        "status_reason": status.get("reason") if status is not None else "unknown",
        "os_guess": None,
        "ports": [],
    }

    # OS guess
    osmatch = host.find(".//osmatch")
    if osmatch is not None:
        host_data["os_guess"] = {
            "name": osmatch.get("name"),
            "accuracy": osmatch.get("accuracy"),
            "note": "probable — not confirmed",
        }

    # Ports
    for port in host.findall(".//port"):
        portid = int(port.get("portid", 0))
        proto  = port.get("protocol", "tcp")
        state  = port.find("state")
        svc    = port.find("service")

        port_data = {
            "port": portid,
            "protocol": proto,
            "state": state.get("state") if state is not None else "unknown",
            "state_reason": state.get("reason") if state is not None else "unknown",
            "service_name": svc.get("name") if svc is not None else None,
            "service_product": svc.get("product") if svc is not None else None,
            "service_version": svc.get("version") if svc is not None else None,
            "probable_protocol": PROTOCOL_PORT_MAP.get(portid, f"port-{portid}"),
            "note": "service identification is probabilistic",
        }
        host_data["ports"].append(port_data)

    result["hosts"].append(host_data)

# Load existing JSON if present and merge
try:
    with open(json_out, "r") as f:
        existing = json.load(f)
    if "nmap_scans" not in existing:
        existing = {"previous_data": existing, "nmap_scans": []}
    existing["nmap_scans"].append(result)
    final = existing
except (FileNotFoundError, json.JSONDecodeError):
    final = {"nmap_scans": [result]}

with open(json_out, "w") as f:
    json.dump(final, f, indent=2)

print(f"  Wrote: {json_out}")
open_ports = [p for h in result["hosts"] for p in h["ports"] if p["state"] == "open"]
print(f"  Open ports found: {len(open_ports)}")
for p in open_ports:
    svc = p["service_name"] or p["probable_protocol"]
    print(f"    port {p['port']}/{p['protocol']}  {p['state']}  {svc}  {p['service_product'] or ''} {p['service_version'] or ''}")
PYEOF

echo ""
echo "================================================================"
info "Scan complete."
echo ""
echo "  nmap XML  : $NMAP_XML"
echo "  nmap text : $NMAP_TXT"
echo "  JSON out  : $JSON_OUT"
echo ""
echo "  Review the text output above for open ports and service guesses."
echo "  Check output/ports_services.json for machine-readable results."
echo "================================================================"
