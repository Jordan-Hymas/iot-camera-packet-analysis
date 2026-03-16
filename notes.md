# Research Notes — IoT Camera Packet Analysis

---

## Observed Network Context

**SSID:** `iot-network`

| IP | Role | Notes |
|---|---|---|
| `192.168.1.212` | MacBook-Pro-4 (capture host) | Running tshark/tcpdump on en0 |
| `192.168.1.241` | Phone | Running camera app being tested |
| `192.168.1.122` | Suspected IP camera | Identity not yet confirmed — probable camera |
| `192.168.1.1` | Gateway / router | |
| `192.168.1.135` | Unknown device | Identified as ASIX-chipset device via Bettercap ARP observation. ASIX makes USB-to-Ethernet and USB-to-Serial chips — could be a network bridge, embedded device, or dongle |

**Discovery method used:** Bettercap passive ARP observation (host discovery only, no spoofing). Bettercap is not used going forward.

---

## Hypotheses

_Ranked by likelihood based on initial context. All marked **probable** until supported by capture evidence._

1. **Camera uses cloud relay for remote access** — probable. Most consumer IoT cameras route remote viewing through a vendor cloud service rather than directly exposing a port. Evidence to look for: DNS queries to vendor domains, persistent TCP connections from camera to remote IPs.

2. **Camera supports local RTSP streaming** — possible. Many cameras expose `rtsp://192.168.1.122:554/` for local NVR or direct streaming. Evidence to look for: port 554 open in nmap, RTSP packets in capture when app opens live view.

3. **Camera uses mDNS or SSDP for local discovery** — probable. Most consumer cameras announce themselves via mDNS (`_camera._tcp.local` or similar) or SSDP for app-based discovery. Evidence to look for: mDNS or SSDP packets in capture on app launch.

4. **Phone talks to camera directly for live view, then to cloud for everything else** — possible. Some apps use a hybrid model: local RTSP or proprietary stream for low-latency live view, cloud for notifications, recordings, and settings sync.

5. **Camera has an embedded HTTP API** — possible. Many cameras expose a private HTTP or HTTPS API on port 80/443/8080. Evidence to look for: HTTP traffic from phone to `192.168.1.122`, open port in scan.

6. **192.168.1.135 (ASIX device) is related to the camera** — uncertain. ASIX chipsets appear in USB network adapters and embedded hardware. Could be a base station, hub, or bridge for the camera. Worth noting and monitoring.

---

## Session Log

| Date | Action | Notes |
|---|---|---|
| _(run check_env.sh and fill in)_ | Environment check | |
| | First capture | |
| | Camera scan | |

---

## Next Passive Checks

- [ ] Run `check_env.sh` and confirm all tools available
- [ ] Start capture, open camera app, trigger live view, stop capture
- [ ] Run `analyze_capture.py` on filtered capture
- [ ] Run `scan_camera.sh` for TCP port enumeration
- [ ] Review `dns_summary.json` for vendor domain patterns
- [ ] Review `endpoint_summary.json` for local vs cloud traffic split
- [ ] Check if port 554 appears open — if yes, probe with `ffprobe` (read-only)
- [ ] Check if mDNS/SSDP is active — if yes, enumerate with `dns-sd -B`
- [ ] Identify TLS SNI domains if HTTPS traffic to cloud is observed
- [ ] Investigate `192.168.1.135` — passive only: observe traffic, check mDNS name

---

## Future Implementation Repo Boundary

This repository (`iot-camera-packet-analysis`) is **observation only**:
- Passive capture
- Protocol identification
- Port enumeration (conservative)
- Traffic pattern analysis

A separate future repository may contain:
- Clean-room implementation of a local camera client
- Protocol reverse-engineering based on findings here
- Local control or integration (e.g., RTSP viewer, ONVIF client)

That work must be kept separate to maintain a clear chain of custody between observation and implementation. Do not mix implementation code into this repo.

---

## Raw Observations

_Add timestamped notes here as captures are reviewed._

```
[YYYY-MM-DD HH:MM] —
```
