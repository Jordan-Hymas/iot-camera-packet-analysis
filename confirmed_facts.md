# Confirmed Facts — IoT Camera Protocol

**Last updated:** 2026-03-16
**Sources:** nmap, passive WiFi capture, iPhone rvi0 capture, MacBook direct client sessions
**Status:** All entries confirmed by observed evidence. Nothing speculative.

---

## Camera Units Tested

| # | IP | MAC | Brand | UID | Notes |
|---|-----|-----|-------|-----|-------|
| 1 | `192.168.1.122` | `50:49:56:0B:90:0E` | ICOSN | `FTYD757774ICOSN` | QR code confirmed |
| 2 | `192.168.1.157` | `??:??:??:0B:9D:B1` | TQKYF | `FTYD761265TQKYF` (derived) | iPhone capture |

**UID formula (confirmed):** `FTYD` + `decimal(uint24(mac_last3))` + brand_suffix
- Camera 1: `0x0B900E` = 757774 → `FTYD757774ICOSN`
- Camera 2: `0x0B9DB1` = 761265 → `FTYD761265TQKYF`

**QR code format (confirmed from camera 1):** `3;{UID};{user};{pass}` → `3;FTYD757774ICOSN;admin;admin`

---

## Network

| Field | Value | Evidence |
|---|---|---|
| Local discovery/session port | UDP 32108 | nmap, captures |
| Relay port | UDP 32100 | all relay traffic |
| MAC OUI `50:49:56` | unregistered | nmap |
| WAN/public IP | `174.126.28.75` | relay cmd 0x01 echo |
| Gateway | `192.168.1.1` (Ubiquiti UniFi) | network config |

**Relay servers** (camera contacts all three simultaneously):

| IP | Port | Provider |
|---|---|---|
| `146.56.226.66` | 32100 | Alibaba Cloud |
| `170.106.50.82` | 32100 | Alibaba Cloud |
| `35.156.204.247` | 32100 | AWS eu-central-1 |

---

## Wire Protocol

**Magic byte:** `0xf1` — present in every packet.

**Header format:** `[0xf1][cmd][len_hi][len_lo][payload...]`
- Length field = big-endian uint16, payload bytes only (not including 4-byte header)

---

## Device Identity Block (20 bytes, bytes 4–23 of all packets)

```
Offset  Bytes                     Value               Field
0-7     46 54 59 44 00 00 00 00   "FTYD" + 4 zeros    UID prefix (shared by all cameras)
8-11    00 0b 90 0e               (binary)            MAC suffix: 00 + last 3 MAC bytes
12-19   49 43 4f 53 4e 00 00 00   "ICOSN" + 3 zeros   Brand/SDK string
```

Camera 2 identity block:
```
0-7     46 54 59 44 00 00 00 00
8-11    00 0b 9d b1
12-19   54 51 4b 59 46 00 00 00   "TQKYF" + 3 zeros
```

---

## Exact Observed Packets

### Phone → Broadcast discovery (cmd 0x36)
```
f13600144654594400000000000b900e49434f534e000000
```
Sent to `255.255.255.255:32108`. Repeated ~every 7 seconds.

### Phone → Keepalive ping (cmd 0x30)
```
f1300000
```
Sent to `255.255.255.255:32108`. No payload.

### Camera → Relay registration (cmd 0x10, camera 1)
```
f11000284654594400000000000b900e49434f534e0000000800020100006c7d7a01a8c00000000000000000
```
Sent to all three relay servers within ~1 second of phone discovery broadcast.

**Relay registration payload structure (bytes 24–43):**
```
Offset  Bytes           Value               Field
24-27   08 00 02 01     8.0.2.1             Firmware version (probable)
28-29   00 00           0                   Padding
30-31   6c 7d           32108 (LE)          Camera local UDP port
32-35   7a 01 a8 c0     192.168.1.122 (LE)  Camera local IPv4
36-43   00×8                                Padding
```

---

## Relay Server Protocol

### f1 00 → f1 01 (Hello / Hello ACK)
Relay echoes our WAN IP:port back (STUN-like).
```
f10100100002a0c34b1c7eae0000000000000000
  port = 0xc3a0 LE = 50080    IP LE = 174.126.28.75
```

### f1 10 → f1 11 (Connect / Connect ACK)
```
f111000400000000   payload = 00000000 = camera offline / not registered
```

### f1 20 → f1 21 + f1 40 × 2 (PUNCH / PUNCH_ACK + PUNCH_TO)
Client sends f1 20 with DEVICE_IDENTITY (20 bytes) to look up camera.
Relay responds with:
- `f1 21` — 4-byte status (`00000000` = camera registered and online)
- `f1 40` × 2 — camera LAN address, then camera WAN address

**Address block format (all f1 01 and f1 40 payloads — 16 bytes):**
```
Offset  Bytes     Field
0-1     00 02     type/flags (constant)
2-3     XX XX     port, little-endian
4-7     XX XX XX XX  IPv4, little-endian
8-15    00×8      padding
```

**Example — camera 2 online (from iPhone capture 2026-03-16):**
```
f1 40  LAN: 192.168.1.157:32108
f1 40  WAN: 174.126.28.75:32108
```

**Camera 1 relay status notes:**
- Relay at 146.56.226.66 returns `f1 21` with status `fc000000` or `fe000000` for camera 1 — no f1 40 address block returned. Camera 1 responds to direct LAN handshake without relay address discovery.

---

## Full P2P Session Handshake

**Source:** iPhone rvi0 capture `iphone_20260316_103428.pcapng` (9968 packets) + MacBook direct client sessions.

| Step | Direction | Cmd | Payload |
|------|-----------|-----|---------|
| 1 | Client → Relay | 0x20 PUNCH | DEVICE_IDENTITY (20b) × 3 |
| 2 | Relay → Client | 0x21 PUNCH_ACK | 4-byte status |
| 2 | Relay → Client | 0x40 PUNCH_TO × 2 | Camera LAN address, camera WAN address |
| 3 | Client → Camera | 0x41 HOLE_PUNCH | DEVICE_IDENTITY × 6 |
| 4 | Camera → Client | 0x42 SESSION_CONF | DEVICE_IDENTITY (20b) |
| 5 | Client → Camera | 0x42 SESSION_CONF | Echo camera's payload back |
| 6 | Client → Camera | 0xe0 SESSION_SETUP | empty |
| 6 | Camera → Client | 0xe0 SESSION_SETUP | empty (or 16 zero bytes) |
| 7 | Client → Camera | 0xe1 SESSION_ACK | empty |
| 7 | Camera → Client | 0xe1 SESSION_ACK | empty (or 16 zero bytes) |
| 8 | Client → Camera | 0xd1 AV_CMD | AV capability negotiation round 1 |
| 8 | Camera → Client | 0xd0 AV_DATA | Capability response round 1 |
| 9 | Client → Camera | 0xd1 AV_CMD | AV capability negotiation round 2 |
| 9 | Camera → Client | 0xd0 AV_DATA | Capability response round 2 |
| 10 | Camera → Client | 0xd0 AV_DATA | MJPEG video frames |
| 10 | Client → Camera | 0xd1 AV_CMD | Batch frame ACK |
| 11 | Camera → Client | 0xe0 SESSION_SETUP | Periodic keepalive (~1–2s interval) |
| 11 | Client → Camera | 0xe1 SESSION_ACK | Keepalive echo |

**Steps 1–9 fully confirmed from MacBook direct client (iot-camera-client).**
Steps 1–11 fully confirmed from iPhone rvi0 capture.

---

## AV Capability Negotiation Payloads (camera 2 / TQKYF, confirmed 2026-03-16)

**Round 1:**
```
Phone → Camera  f1 d1: d1000000010a2010a400ff0000000000
Camera → Phone  f1 d0: d1000000010a20110c00ffff00000000
```

**Round 2:**
```
Phone → Camera  f1 d1: d1000001010a08100400ff0053734a30
Camera → Phone  f1 d0: d1000001010a08118000ffff00000000
```

AV negotiation payloads for camera 1 (ICOSN) are pending — require capture of phone traffic directly to 192.168.1.122.

---

## MJPEG Video Stream (inside f1 d0 payload)

**f1 d0 data payload format:**
```
Offset  Size  Value   Field
0       1     0xd1    sub-command (constant)
1       1     0x01    flags (constant)
2       1     seq_hi  frame sequence number, high byte
3       1     seq_lo  frame sequence number, low byte
4+      var   data    JPEG fragment (starts ff d8 on first, ends ff d9 on last)
```

- Camera splits JPEG frames across multiple f1 d0 packets with incrementing sequence numbers
- Reassemble: concatenate data bytes, extract `ff d8 ... ff d9` boundaries
- Every ~14 packets a keepalive sentinel `55 aa 15 a8 ...` is interspersed — skip it

**f1 d1 ACK payload format:**
```
d2 01 00 [count] [seq_hi seq_lo] × count
```
Phone ACKs batches of ~5–8 frames.

---

## Architecture

- **No open TCP ports.** Zero open TCP ports on any camera. No RTSP, HTTP, ONVIF.
- **Video is direct LAN P2P — not through relay.** 441 packets confirmed directly to 192.168.1.157:32108 in iPhone capture. Relay is used only for address discovery.
- **Relay is stateless for video.** After the relay PUNCH gives camera address, all video flows directly over LAN UDP.
- **Camera responds to HOLE_PUNCH on LAN** regardless of whether relay returned its address — confirmed with camera 1 (192.168.1.122).
- **MacBook passive WiFi capture limitation.** En0 in infrastructure mode cannot see unicast traffic between other LAN devices. Use iPhone rvi0 virtual interface for full traffic capture.

---

## Capture Method (iPhone rvi0)

```bash
# Connect iPhone via USB, then:
rvictl -s <UDID>                              # creates rvi0 virtual interface
sudo tshark -i rvi0 -p -w captures/<file>.pcapng   # -p disables promiscuous mode (required)
# Open camera in app, then Ctrl+C to stop
rvictl -x <UDID>                              # clean up
```

iPhone UDID: `00008140-001808CC2062201C`

---

## What Is Confirmed Absent

| Feature | Result |
|---|---|
| Open TCP ports | None — nmap SYN scan confirmed |
| RTSP / HTTP / HTTPS / ONVIF | Not present |
| mDNS advertisement | None |
| DNS queries from camera | None observed |
| TLS on relay connection | None — no SNI observed |

---

*This file is the single source of truth for client development. Facts only — no speculation.*
