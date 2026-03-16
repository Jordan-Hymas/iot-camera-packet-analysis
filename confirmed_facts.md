# Confirmed Facts — IoT Camera 192.168.1.122

**Generated:** 2026-03-15
**Source:** Passive capture + nmap analysis in `iot-camera-packet-analysis` repo
**Status:** All entries below are confirmed by observed evidence. Nothing speculative.

---

## Network Identity

| Field | Value | Evidence |
|---|---|---|
| Camera IP | `192.168.1.122` | ARP response, packet source |
| Camera MAC | `50:49:56:0B:90:0E` | nmap ARP probe |
| MAC OUI | `50:49:56` — unregistered | nmap reports "Unknown" |
| Local discovery port | UDP 32108 | nmap open\|filtered + observed traffic |
| Relay port | 32100 | observed outbound UDP/TCP to relay servers |
| Local IP in protocol | `7a 01 a8 c0` (LE) = 192.168.1.122 | decoded from relay registration packet |
| Local port in protocol | `6c 7d` (LE) = 32108 | decoded from relay registration packet |

## Relay Servers (camera contacts all three simultaneously)

| IP | Port | Cloud provider (probable) |
|---|---|---|
| `146.56.226.66` | 32100 | Alibaba Cloud |
| `170.106.50.82` | 32100 | Alibaba Cloud |
| `35.156.204.247` | 32100 | AWS eu-central-1 |

## Protocol

| Field | Value | Evidence |
|---|---|---|
| Magic byte | `0xf1` | present in every observed packet |
| Header format | `[magic][cmd][len_hi][len_lo][payload...]` | consistent across all packet types |
| Length field | big-endian uint16, payload only | verified against observed packet sizes |

## Observed Packets (exact hex — ground truth for client implementation)

### Phone → Broadcast discovery (cmd 0x36)
```
f13600144654594400000000000b900e49434f534e000000
```
- Sent to `255.255.255.255:32108`
- Repeated approximately every 7 seconds while app is open
- Contains full device identity block

### Phone → Keepalive ping (cmd 0x30)
```
f1300000
```
- Sent to `255.255.255.255:32108`
- 4 bytes total, no payload

### Camera → Relay registration (cmd 0x10)
```
f11000284654594400000000000b900e49434f534e0000000800020100006c7d7a01a8c00000000000000000
```
- Sent to all three relay servers simultaneously
- Triggered within ~1 second of phone discovery broadcast
- Contains camera local IP (192.168.1.122) and local port (32108) in little-endian

## Device Identity Block (bytes 4–23 of all packets)

```
Offset  Bytes               ASCII / value       Field
4-11    46 54 59 44 00 00 00 00   "FTYD\0\0\0\0"    UID prefix field
12-15   00 0b 90 0e               (binary)          MAC suffix (last 3 of 50:49:56:0B:90:0E)
16-23   49 43 4f 53 4e 00 00 00   "ICOSN\0\0\0"     Brand/SDK identifier string
```

## Relay Registration Extra Fields (bytes 24–43, cmd 0x10 only)

```
Offset  Bytes           Value             Field
24-27   08 00 02 01     8.0.2.1           Probable firmware version
28-29   00 00           0                 Padding / unknown
30-31   6c 7d           32108 (LE)        Camera local UDP port
32-35   7a 01 a8 c0     192.168.1.122 (LE)  Camera local IPv4 address
36-43   00 00 00 00 00 00 00 00            Padding
```

## What Is Confirmed Absent

| Feature | Result | Evidence |
|---|---|---|
| Open TCP ports (any common camera port) | None | nmap SYN scan, 0 open |
| RTSP (port 554) | Not open | nmap + no RTSP packets in capture |
| HTTP API (80, 8080) | Not open | nmap + no HTTP packets in capture |
| HTTPS API (443, 8443) | Not open | nmap |
| ONVIF (3702) | Not open | nmap |
| mDNS advertisement | None | dns-sd enumeration — no camera services |
| DNS queries from camera | None | 30 DNS domains observed, camera IP in none |
| TLS/HTTPS on relay connection | None | SNI extraction returned empty |
| Local video stream to phone | None | no direct phone↔camera packets observed |

## Timing / Behavior Pattern

- Camera sends relay registration (cmd 0x10) to all three relay servers within ~1 second of phone discovery broadcast
- Camera relay keepalive interval: approximately every 8 seconds
- Phone discovery broadcast interval: approximately every 7 seconds
- Pattern is consistent with NAT hole-punch keep-alive to maintain relay registration

## Full Camera UID (discovered 2026-03-15 from 0x11 broadcast)

The camera broadcasts a second, non-0xf1 protocol on port 32108 (magic byte `0x11`).
This broadcast contains the full device UID:

```
FTYD GUXE646665HBNRO
```

- `FTYD`          — 4-byte prefix, matches uid_field in 0xf1 packets
- `GUXE646665HBNRO` — 15-character unique device ID (probable Reolink UID format)

The 0x11 broadcast header: `11 0a ff 0e 90 00 ff ff ...`  (magic=0x11, not 0xf1)

## Handshake Commands Confirmed (from intercept session 2026-03-15)

| Cmd | Sender | Payload | Confirmed |
|-----|--------|---------|-----------|
| 0x36 | phone → camera | DEVICE_IDENTITY (20 bytes) | YES |
| 0x21 | camera → phone | `fc000000` (4 bytes) | YES |
| 0x30 | phone → camera | empty | YES |
| 0x41 | camera → phone | DEVICE_IDENTITY (20 bytes) | YES |
| 0x42 | phone → camera | DEVICE_IDENTITY (20 bytes) | YES — new, captured in intercept |
| 0x43 | camera → phone | unknown | SPECULATIVE — 0x43 attempted, did not advance session |

## Critical Architecture Finding

**The real camera ignores broadcast 0x36 packets from the phone** — verified in original capture.
No `f1 21` from camera to phone exists in the `filtered_20260315_222013.pcapng` capture.
The camera uses cloud relay (port 32100) exclusively for sessions and video.
Local port 32108 responds to UNICAST discovery but video traffic goes via relay.

## Relay Server Response Protocol (confirmed 2026-03-16 from relay probe)

All relay response payloads (cmd 0x01, 0x40) share a common 16-byte address block format:

```
Offset  Bytes       Value                   Field
0-1     00 02       type/flags              always 0x0002 in observed responses
2-3     XX XX       port (little-endian)    UDP port
4-7     XX XX XX XX IP (little-endian)      IPv4 address
8-15    00 * 8      padding
```

### cmd=0x01 — Relay Hello ACK (response to f1 00)
Relay echoes our own external IP and port back (STUN-like reflection).
```
Example: f10100100002a0c34b1c7eae0000000000000000
  port = 0xc3a0 (LE) = 50080   (our UDP source port as seen by relay)
  IP   = 4b1c7eae  (LE) = 174.126.28.75  (our WAN/public IP)
```
Confirmed: relay at 146.56.226.66 and 170.106.50.82 both respond.
AWS relay 35.156.204.247 did NOT respond — camera not registered there.

### cmd=0x11 — Connect ACK (response to f1 10)
```
Example: f111000400000000
  payload = 00000000 = status code 0
```
Status `00000000` = camera UID not currently registered / camera offline.
The tested camera (192.168.1.122) was offline at time of probe (2026-03-16).

### cmd=0x40 — Punch-To address (relay sends two: LAN + WAN)
Relay sends two 0x40 packets: one with peer's LAN address, one with WAN address.
When camera is offline, relay returns the PHONE's address instead (stale registration).
```
Packet 1 (LAN): f140001000020000f101a8c00000000000000000
  port = 0      IP (LE) = 192.168.1.241  = Phone LAN IP

Packet 2 (WAN): f1400010000212ae4b1c7eae0000000000000000
  port = 0xae12 (LE) = 44562   IP (LE) = 174.126.28.75  (shared WAN IP — same network)
```
When camera IS online and registered: relay will return camera's LAN + WAN addresses instead.

### Our WAN/Public IP (confirmed 2026-03-16)
`174.126.28.75` — confirmed from relay's 0x01 echo response.

## Camera Identity from QR Code (confirmed 2026-03-15)

| Field | Value |
|---|---|
| Full UID | `FTYD757774ICOSN` |
| Username | `admin` |
| Password | `admin` |
| QR format | `3;{UID};{user};{pass}` |
| UID formula | `FTYD` + `decimal(uint24(mac_last3))` + `ICOSN` |
| MAC formula | `50:49:56:0B:90:0E` → last3 = `0x0B900E` = 757774 → `FTYD757774ICOSN` |

## Unknown / Unconfirmed

- Correct response to cmd 0x42 (0x43 attempted — phone restarted session, did not advance)
- Relay auth mechanism — f1 14 sent with plaintext and MD5 creds, no relay response. Auth may happen after punch-through, not at hello stage.
- Video stream request command format — needs capture of port 32100 traffic during successful live view on a WORKING camera
- Exact relay sequence when camera IS online — need to probe again with a working camera

---

*This file is the single source of truth for client development.*
*Do not add speculative entries — keep this file facts-only.*
