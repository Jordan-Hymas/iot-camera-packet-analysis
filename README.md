# IoT Camera Packet Analysis

Passive traffic capture and protocol analysis for an IoT camera on a controlled lab network.
All devices are owned. Passive observation only — no exploitation, no credential attacks.

**Client repo:** `iot-camera-client` (implementation based on findings here)

---

## Network Environment

| Role | IP | Note |
|---|---|---|
| Capture host | `192.168.1.212` | MacBook-Pro-4 |
| Phone | `192.168.1.241` | Running vendor camera app |
| Camera | `192.168.1.122` | IoT IP camera under analysis |
| Gateway | `192.168.1.1` | Ubiquiti UniFi |

**SSID:** `iot-network` | **Capture interface:** `en0`

---

## Confirmed Findings

### Camera Identity

| Field | Value | Evidence |
|---|---|---|
| MAC | `50:49:56:0B:90:0E` | nmap ARP probe |
| Full UID | `FTYD757774ICOSN` | QR code |
| Username | `admin` | QR code |
| Password | `admin` | QR code |
| UID formula | `FTYD` + `decimal(uint24(mac_last3))` + `ICOSN` | reverse-engineered |
| Local port | `32108` UDP | capture + nmap |
| Relay port | `32100` UDP | outbound traffic |

### Protocol

- Magic byte `0xf1` — present in every packet
- Header: `[magic][cmd][len_hi][len_lo][payload...]` (big-endian length)
- Camera contacts three relay servers simultaneously on port 32100: Alibaba Cloud (`146.56.226.66`, `170.106.50.82`) and AWS eu-central-1 (`35.156.204.247`)
- **Architecture is relay-only** — zero open TCP ports, no RTSP, no HTTP, no ONVIF locally

### Confirmed Packets (exact hex)

```
Phone → broadcast discovery (cmd 0x36):
  f13600144654594400000000000b900e49434f534e000000

Phone → ping (cmd 0x30):
  f1300000

Camera → relay registration (cmd 0x10):
  f11000284654594400000000000b900e49434f534e0000000800020100006c7d7a01a8c00000000000000000
```

### Confirmed Handshake Sequence

| Cmd | Sender | Payload | Status |
|---|---|---|---|
| `0x36` | phone → camera | DEVICE_IDENTITY (20 bytes) | Confirmed |
| `0x21` | camera → phone | `fc000000` | Confirmed |
| `0x30` | phone → camera | empty | Confirmed |
| `0x41` | camera → phone | DEVICE_IDENTITY (20 bytes) | Confirmed |
| `0x42` | phone → camera | DEVICE_IDENTITY (20 bytes) | Confirmed |
| `0x43` | camera → phone | unknown | Speculative — tried, did not advance session |

### Confirmed Absent

| Feature | Result |
|---|---|
| Open TCP ports | None — nmap SYN scan confirmed |
| RTSP (554) | Not open |
| HTTP API (80, 8080) | Not open |
| ONVIF (3702) | Not open |
| Local video stream | None observed — relay-only architecture |
| TLS on relay connection | None — SNI extraction empty |

---

## Project Structure

```
iot-camera-packet-analysis/
  README.md                  — this file
  confirmed_facts.md         — single source of truth, confirmed evidence only
  notes.md                   — researcher notes and hypotheses
  captures/                  — raw .pcapng files (never deleted)
  analysis/                  — markdown reports from each analysis run
  scripts/
    check_env.sh             — verify tools and interface availability
    start_capture.sh         — begin passive capture (full + filtered)
    stop_capture.sh          — stop capture and report file sizes
    analyze_capture.py       — parse pcapng, produce JSON + markdown report
    scan_camera.sh           — conservative nmap recon of camera IP
  output/
    dns_summary.json
    endpoint_summary.json
    ports_services.json
    timeline.json
    nmap_<ts>.xml / .txt
```

---

## Prerequisites

| Tool | Install |
|---|---|
| `tshark` | `brew install wireshark` |
| `nmap` | `brew install nmap` |
| `python3` | pre-installed on macOS |

### Capture Permissions (macOS)

```bash
# Option A: sudo (simplest)
sudo bash scripts/start_capture.sh

# Option B: persistent group membership
sudo dseditgroup -o edit -a "$USER" -t user access_bpf
# log out and back in
```

---

## Workflow

```bash
# 1. Verify environment
bash scripts/check_env.sh

# 2. Start capture (before opening phone app)
sudo bash scripts/start_capture.sh

# 3. On phone: open app, open live view, navigate around, close app

# 4. Stop capture
sudo bash scripts/stop_capture.sh

# 5. Analyse
python3 scripts/analyze_capture.py --file captures/filtered_<ts>.pcapng

# 6. Review
cat analysis/report_<ts>.md

# 7. Optional camera scan
sudo bash scripts/scan_camera.sh 192.168.1.122
```

---

## Next Capture Target

Capture port 32100 relay traffic while the phone app is successfully showing live view.
This will reveal the relay session authentication sequence and video stream request format,
which is needed to implement `client/stream.py` in the `iot-camera-client` repo.

---

## Legal

Owned devices only. Lab network `iot-network`. Passive capture. No exploitation.
