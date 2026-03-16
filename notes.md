# Research Notes — IoT Camera Packet Analysis

---

## Observed Network Context

**SSID:** `iot-network`

| IP | Role | Notes |
|---|---|---|
| `192.168.1.212` | MacBook-Pro-4 (capture host) | Running tshark/tcpdump on en0 |
| `192.168.1.241` | Phone | Running camera app being tested |
| `192.168.1.122` | Suspected IP camera | **Probable Reolink camera** — confirmed active, MAC `50:49:56:0B:90:0E` (OUI unregistered, consistent with Chinese OEM hardware), outbound P2P relay confirmed |
| `192.168.1.1` | Gateway / router | Ubiquiti UniFi — confirmed via DNS query to `unifi.ui.com` |
| `192.168.1.135` | Unknown device | Identified as ASIX-chipset device via Bettercap ARP observation. ASIX makes USB-to-Ethernet and USB-to-Serial chips — could be a network bridge, embedded device, or dongle |

**Discovery method used:** Bettercap passive ARP observation (host discovery only, no spoofing). Bettercap is not used going forward.

---

## Hypotheses

_Updated after Session 1 capture and nmap scan (2026-03-15). Confirmed findings marked **CONFIRMED**. Refuted findings marked **REFUTED**._

1. **Camera uses cloud relay for remote access — CONFIRMED.**
   Camera (`192.168.1.122`) contacts three remote IPs exclusively on port 32100. Phone contacts the same IPs on the same port. No direct local communication between phone and camera observed. All video traffic routes through Alibaba Cloud relay servers.

2. **Camera is likely a Reolink device — PROBABLE (strong).**
   Evidence: port 32100 (Reolink P2P relay), port 32108 UDP broadcast (Reolink local discovery), Alibaba Cloud relay IPs, MAC OUI `50:49:56` (unregistered, consistent with Reolink OEM). Phone app queries `adgotest.cn-guangzhou.log.aliyuncs.com` and `unad.oss-accelerate.aliyuncs.com` — Alibaba Cloud SDKs commonly embedded in Reolink's app. Not yet confirmed — could be a Reolink clone using the same P2P SDK.

3. **Camera supports local RTSP streaming — UNCONFIRMED (possible).**
   nmap found 0 open TCP ports including port 554. RTSP not observed in capture. However, some Reolink models only expose RTSP when explicitly enabled in settings, or on a non-standard port. Not refuted — requires further investigation.

4. **Camera uses mDNS for local discovery — REFUTED.**
   dns-sd enumeration showed no camera mDNS services. All mDNS traffic in capture originated from MacBook-Pro-4. Camera does not advertise via mDNS.

5. **Camera uses SSDP/UPnP for local discovery — UNCERTAIN.**
   189 SSDP packets observed in capture but source unconfirmed. Likely from router (Ubiquiti UniFi) or phone. Camera has no open ports consistent with UPnP hosting. Camera may use port 32108 UDP broadcast as its sole local discovery mechanism instead.

6. **Phone talks to camera directly for live view — REFUTED.**
   Phone never contacted `192.168.1.122` directly in capture. All phone-to-camera communication goes via remote relay IPs on port 32100.

7. **Camera has an embedded HTTP API — PROBABLE REFUTED.**
   nmap found no open ports on 80, 443, 8080, or 8443. No HTTP traffic from phone to camera IP observed. Camera may have a disabled or firewall-blocked local API, or none at all.

8. **192.168.1.135 (ASIX device) is related to the camera — UNCERTAIN.**
   Not yet investigated. Still unidentified.

---

## Session Log

| Date | Action | Notes |
|---|---|---|
| 2026-03-15 22:17 | Environment check | tshark missing — installed via `brew install wireshark`. tcpdump, nmap, python3 all present. User in access_bpf group. |
| 2026-03-15 22:18 | First capture (tcpdump, discarded) | Captured before tshark installed. Not analyzed. |
| 2026-03-15 22:20 | Session 1 capture (tshark) | `full_20260315_222013.pcapng` (20MB), `filtered_20260315_222013.pcapng` (260KB). ~2.5 min duration. App actions performed: live view, snapshot, recordings, settings, close. |
| 2026-03-15 22:23 | Analysis — Session 1 | 30 DNS domains, 732 connection records, 124 mDNS packets, 189 SSDP packets. Camera contacts port 32100 (Alibaba Cloud). No RTSP. No HTTP. |
| 2026-03-15 22:30 | mDNS enumeration (`dns-sd`) | No camera mDNS services found. All services were MacBook-Pro-4. |
| 2026-03-15 22:31 | nmap scan of `192.168.1.122` | Host confirmed up (ARP 9ms). MAC `50:49:56:0B:90:0E`. 0 open TCP ports across all scanned camera ports. |

---

## Next Passive Checks

**Completed:**
- [x] Run `check_env.sh` and confirm all tools available
- [x] Start capture, open camera app, trigger live view, stop capture
- [x] Run `analyze_capture.py` on filtered capture
- [x] Run `scan_camera.sh` for TCP port enumeration
- [x] Review `dns_summary.json` for vendor domain patterns
- [x] Review `endpoint_summary.json` for local vs cloud traffic split
- [x] Check if mDNS active — enumerated with `dns-sd -B` — camera not advertising
- [x] Check if port 554 open — not open in nmap

**Remaining:**
- [ ] UDP scan camera on ports 32100, 32108, 5353, 1900: `sudo nmap -sU -p 32100,32108,5353,1900 --reason 192.168.1.122`
- [ ] Capture specifically the app discovery phase (close app fully, start capture, open app fresh) — isolate port 32108 broadcast handshake
- [ ] Extract TLS SNI fields from captured HTTPS traffic to identify cloud domains camera uses: `tshark -r captures/filtered_20260315_222013.pcapng -Y "tls.handshake.type == 1" -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name`
- [ ] Investigate `192.168.1.135` — passive only: observe traffic, attempt mDNS name lookup
- [ ] Confirm or deny Reolink identity — check if MAC OUI `50:49:56` maps to a known vendor via an OUI database
- [ ] If Reolink confirmed: check whether local RTSP can be enabled in camera settings, then re-scan port 554
- [ ] Capture a longer session (~10 min idle) to observe camera keepalive pattern to relay servers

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

## Confirmed Findings (as of 2026-03-15)

- Camera IP `192.168.1.122` is **active** on `iot-network`. ARP response confirmed, MAC `50:49:56:0B:90:0E`.
- Camera makes **outbound-only connections** to `146.56.226.66`, `170.106.50.82`, `35.156.204.247` on **port 32100** (probable Reolink P2P relay via Alibaba Cloud + AWS).
- Camera broadcasts locally to `255.255.255.255` on **port 32108** (probable Reolink local device discovery).
- Camera has **zero open TCP ports** on all common camera service ports. No local HTTP, RTSP, ONVIF, or API exposed.
- Camera makes **no DNS queries** — uses hardcoded relay IP addresses.
- Phone app contacts the **same relay IPs** as the camera on port 32100 — P2P relay architecture confirmed.
- Phone app queries **Alibaba Cloud** domains (`aliyuncs.com`) — consistent with Reolink SDK.
- Gateway is **Ubiquiti UniFi** — confirmed via `unifi.ui.com` DNS queries.
- mDNS services enumerated — **camera not advertising any mDNS services**.
- SSDP traffic (189 packets) source not attributed to camera — likely router or phone.
- UDP port 32108 on camera is **open|filtered** — camera listens for discovery packets here.
- UDP ports 1900 (SSDP), 5353 (mDNS), 32100 on camera are **closed** — ICMP port-unreachable confirmed.

## Decoded Protocol (2026-03-15)

Protocol family: `0xf1` P2P — consistent with PPPP/CS2 SDK used across many Chinese IoT camera brands.

### Packet Header (4 bytes, all packets)
```
[0]   0xf1        magic byte
[1]   cmd         command type
[2-3] length      payload length, big-endian uint16
```

### Observed Command Types
| Hex  | Dec | Sender | Destination | Description |
|------|-----|--------|-------------|-------------|
| 0x36 | 54  | Phone  | 255.255.255.255:32108 | LAN discovery — "camera, are you here?" |
| 0x30 | 48  | Phone  | 255.255.255.255:32108 | Keepalive ping (4 bytes, no payload) |
| 0x10 | 16  | Camera | relay servers:32108 | Relay registration — "I'm at IP:port" |

### Device Identity Block (bytes 4–23, present in all observed packets)
```
Bytes  4-11:  46 54 59 44 00 00 00 00   "FTYD\x00\x00\x00\x00"  UID prefix
Bytes 12-15:  00 0b 90 0e               MAC suffix (last 3 bytes of 50:49:56:0B:90:0E)
Bytes 16-23:  49 43 4f 53 4e 00 00 00   "ICOSN\x00\x00\x00"     brand/SDK identifier
```

### Camera Relay Registration Extra Fields (bytes 24–35, cmd 0x10 only)
```
Bytes 24-27:  08 00 02 01   probable firmware version 8.0.2.1
Bytes 28-29:  00 00         padding
Bytes 30-31:  6c 7d         little-endian uint16 = 32108  (camera's local port)
Bytes 32-35:  7a 01 a8 c0   little-endian IPv4   = 192.168.1.122  (camera's local IP)
Bytes 36-43:  00 00 00 00 00 00 00 00   padding
```

### Exact Observed Payloads (ground truth)
```
Phone discovery (f1 36):  f13600144654594400000000000b900e49434f534e000000
Phone ping (f1 30):       f1300000
Camera relay reg (f1 10): f11000284654594400000000000b900e49434f534e0000000800020100006c7d7a01a8c00000000000000000
```

### Open Questions
- Full camera UID unknown — "FTYD" is the prefix; remaining bytes are zeros in capture (may be truncated or this is the full key field)
- "ICOSN" identity unknown — not a known retail brand; likely an OEM SDK vendor string
- Authentication mechanism unknown — no credentials observed in plaintext capture
- Video stream command format unknown — requires session establishment + further capture
- Relay protocol above UDP 32100 unknown — proprietary binary, no TLS/SNI observed

## Raw Observations

```
[2026-03-15 22:23] Session 1 analysis complete. Top finding: camera contacts port 32100 on Alibaba Cloud IPs only. No local ports open. Reolink P2P architecture is leading hypothesis.
[2026-03-15 22:30] dns-sd showed only MacBook services. Camera is silent on mDNS.
[2026-03-15 22:31] nmap: host up, MAC 50:49:56:0B:90:0E, 0 open ports.
```
