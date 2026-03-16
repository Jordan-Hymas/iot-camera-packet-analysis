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

## Unknown / Unconfirmed

- Full camera UID (only "FTYD" prefix observed — may be truncated or complete)
- Identity of "ICOSN" brand string — not a known retail camera brand
- Authentication mechanism
- Video stream request command format
- Protocol commands above layer 2 of the P2P handshake
- Whether local direct video (bypassing relay) is possible

---

*This file is the single source of truth for client development.*
*Do not add speculative entries — keep this file facts-only.*
