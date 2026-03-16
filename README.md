# IoT Camera Packet Analysis

Passive traffic capture and protocol analysis for an IoT camera on a controlled lab network.

**Scope:** All devices are owned and operated by the researcher. This workflow is passive observation only — no exploitation, no credential attacks, no destructive actions.

---

## Network Environment

| Role | IP | Hostname / Note |
|---|---|---|
| Capture host | `192.168.1.212` | MacBook-Pro-4 |
| Phone | `192.168.1.241` | iOS/Android running camera app |
| Suspected camera | `192.168.1.122` | IoT IP camera under analysis |
| Gateway | `192.168.1.1` | Home router |
| Unknown ASIX device | `192.168.1.135` | Observed on network — identity unknown |

**SSID:** `iot-network`
**Capture interface:** `en0`

---

## Prior Discovery Context

Bettercap was previously used on this network for **host discovery only** (passive ARP observation). The five IPs above were identified during that session. Bettercap is **not required** for this workflow and **not used** in any of the scripts here. All future automation is passive capture and offline analysis only.

---

## Project Structure

```
iot-camera-packet-analysis/
  README.md                  — this file
  notes.md                   — researcher notes and hypotheses
  captures/                  — raw .pcapng files (timestamped, never deleted)
  analysis/                  — markdown reports from each analysis run
  scripts/
    check_env.sh             — verify tools and interface availability
    start_capture.sh         — begin passive capture (full + filtered)
    stop_capture.sh          — stop capture and report file locations
    analyze_capture.py       — parse pcapng, produce JSON + markdown report
    scan_camera.sh           — conservative nmap recon of camera IP
  output/
    dns_summary.json         — DNS queries and resolved domains
    endpoint_summary.json    — remote IPs contacted by camera and phone
    ports_services.json      — destination ports with protocol guesses + nmap results
    timeline.json            — chronological connection and DNS events
    nmap_<ts>.xml            — raw nmap XML
    nmap_<ts>.txt            — human-readable nmap output
```

---

## Prerequisites

| Tool | Required | Install |
|---|---|---|
| `tshark` | Required (capture + analysis) | `brew install wireshark` |
| `tcpdump` | Fallback if no tshark | pre-installed on macOS |
| `nmap` | Required (scan_camera.sh) | `brew install nmap` |
| `python3` | Required (analysis) | pre-installed on macOS |
| `wireshark` | Optional (manual review) | `brew install --cask wireshark` |

`tshark` is the preferred parser. `tcpdump` is used as a fallback for capture only — `analyze_capture.py` requires `tshark` to parse.

### Capture Permissions (macOS)

Packet capture on macOS requires either `sudo` or membership in the `access_bpf` group.

```bash
# Option A: run capture scripts with sudo (simplest)
sudo bash scripts/start_capture.sh

# Option B: add yourself to access_bpf group (persistent)
sudo dseditgroup -o edit -a "$USER" -t user access_bpf
# then log out and back in
```

---

## Operator Workflow

### 0. One-time setup

```bash
cd iot-camera-packet-analysis
bash scripts/check_env.sh
```

Verify all tools pass. Fix any failures before proceeding.

### 1. Start capture (before opening the camera app)

```bash
sudo bash scripts/start_capture.sh
```

This starts two background captures:
- `captures/full_<ts>.pcapng` — everything on `en0`
- `captures/filtered_<ts>.pcapng` — traffic filtered to known IPs + DNS

### 2. Trigger actions in the app

On your phone, open the camera app and perform each action deliberately, with a pause between each:
- Open live view
- Take a snapshot
- Review recorded footage
- Change a setting
- Close the app

This creates distinct traffic patterns that the analysis script can surface.

### 3. Stop capture

```bash
sudo bash scripts/stop_capture.sh
```

Prints the paths to both capture files. Capture files are **never deleted** by any script.

### 4. Run analysis

```bash
python3 scripts/analyze_capture.py --file captures/filtered_<timestamp>.pcapng
```

Produces:
- `output/dns_summary.json`
- `output/endpoint_summary.json`
- `output/ports_services.json`
- `output/timeline.json`
- `analysis/report_<ts>.md`

### 5. Optional: Camera recon scan

```bash
sudo bash scripts/scan_camera.sh
# or with explicit target:
sudo bash scripts/scan_camera.sh 192.168.1.122
```

Performs a conservative TCP SYN scan of the camera IP.
**No login attempts. No exploit checks. No brute force.**

### 6. Review outputs

```bash
cat analysis/report_<ts>.md           # start here — human summary
cat output/dns_summary.json           # domains contacted
cat output/endpoint_summary.json      # cloud vs local traffic breakdown
cat output/ports_services.json        # open ports + service guesses
# open captures/filtered_<ts>.pcapng in Wireshark for manual inspection
```

---

## What the analysis looks for

- DNS queries and resolved cloud hostnames
- Remote IPs contacted by the camera and phone (cloud relay vs local)
- RTSP (port 554/8554) — local video streaming
- ONVIF / WS-Discovery (port 3702/37020) — camera discovery protocol
- mDNS / Zeroconf (port 5353) — local service advertisements
- SSDP / UPnP (port 1900) — device discovery
- HTTP API traffic (unencrypted, if any)
- TLS/HTTPS to cloud endpoints (domain via SNI if visible)
- Proprietary DVR protocols (port 34567/37777 — common on Dahua/EZVIZ)

---

## Repository Boundary

This repository is for **passive capture and packet analysis only**.

A future separate repository may implement a clean-room client or local integration based on lawful findings from this analysis. That work belongs in a different repo to maintain a clear separation between observation and implementation.

---

## Legal Note

This project analyses network traffic on devices and infrastructure owned by the researcher. No third-party systems are targeted. No credentials are extracted or replayed. No exploits are used. All capture is passive.
