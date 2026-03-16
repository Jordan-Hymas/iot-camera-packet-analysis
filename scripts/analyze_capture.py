#!/usr/bin/env python3
"""
analyze_capture.py
Purpose: Parse a .pcapng capture file and produce structured output:
  - output/dns_summary.json        DNS queries and responses
  - output/endpoint_summary.json   Remote IPs contacted by known devices
  - output/timeline.json           Chronological connection events
  - output/ports_services.json     Destination ports and service guesses
  - analysis/report_<ts>.md        Human-readable markdown report

Requirements: tshark must be installed.

Usage:
  python3 scripts/analyze_capture.py --file captures/filtered_<ts>.pcapng
  python3 scripts/analyze_capture.py --file captures/filtered_<ts>.pcapng --out output/
"""

import argparse
import json
import subprocess
import sys
import re
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict

# ---------------------------------------------------------------------------
# Known devices
# ---------------------------------------------------------------------------
KNOWN_DEVICES = {
    "192.168.1.212": "MacBook-Pro-4 (capture host)",
    "192.168.1.241": "Phone",
    "192.168.1.122": "Suspected Camera",
    "192.168.1.1":   "Gateway",
    "192.168.1.135": "Unknown ASIX device",
}

LOCAL_SUBNET_PREFIX = "192.168.1."

# Ports of particular interest for IoT / camera analysis
PROTOCOL_PORT_MAP = {
    80:   "HTTP",
    443:  "HTTPS",
    554:  "RTSP",
    8554: "RTSP-alt",
    1935: "RTMP",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    5353: "mDNS",
    1900: "SSDP/UPnP",
    3702: "WS-Discovery (ONVIF)",
    37020: "ONVIF-discovery",
    10000: "ONVIF-RTP-possible",
    123:  "NTP",
    53:   "DNS",
    67:   "DHCP",
    68:   "DHCP",
    161:  "SNMP",
    5000: "UPnP / generic API",
    8000: "HTTP-alt-2",
}


def run_tshark(args: list[str]) -> str:
    """Run tshark with given arguments and return stdout."""
    cmd = ["tshark"] + args
    print(f"  [tshark] {' '.join(cmd)}", flush=True)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode not in (0, 1, 2):  # tshark exit 1/2 can be benign
            print(f"  [WARN] tshark exited {result.returncode}: {result.stderr[:200]}")
        return result.stdout
    except FileNotFoundError:
        print("[ERROR] tshark not found. Install with: brew install wireshark")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print("[ERROR] tshark timed out.")
        sys.exit(1)


def is_local(ip: str) -> bool:
    return ip.startswith(LOCAL_SUBNET_PREFIX)


def label(ip: str) -> str:
    return KNOWN_DEVICES.get(ip, ip)


def guess_protocol(port: int) -> str:
    return PROTOCOL_PORT_MAP.get(port, f"port-{port}")


# ---------------------------------------------------------------------------
# Extraction functions
# ---------------------------------------------------------------------------

def extract_dns(pcap_file: str) -> list[dict]:
    """Extract DNS queries and responses."""
    print("\n[*] Extracting DNS records...")
    fields = [
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "dns.qry.name",
        "-e", "dns.resp.name",
        "-e", "dns.a",
        "-e", "dns.aaaa",
        "-e", "dns.flags.response",
    ]
    output = run_tshark([
        "-r", pcap_file,
        "-Y", "dns",
        "-T", "fields",
        "-E", "separator=|",
        "-E", "quote=d",
        "-E", "header=n",
    ] + fields)

    records = []
    for line in output.splitlines():
        parts = [p.strip('"') for p in line.split("|")]
        if len(parts) < 8:
            continue
        ts, src, dst, qname, rname, a_rec, aaaa_rec, is_resp = parts
        if not qname and not rname:
            continue
        rec = {
            "timestamp": ts,
            "src": src,
            "dst": dst,
            "query": qname or None,
            "response_name": rname or None,
            "a_records": [r for r in a_rec.split(",") if r] if a_rec else [],
            "aaaa_records": [r for r in aaaa_rec.split(",") if r] if aaaa_rec else [],
            "is_response": is_resp == "1",
        }
        records.append(rec)

    print(f"  Found {len(records)} DNS records.")
    return records


def extract_connections(pcap_file: str) -> list[dict]:
    """Extract TCP/UDP connection-level data (first packet per stream)."""
    print("\n[*] Extracting connection records...")
    fields = [
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "_ws.col.Protocol",
    ]
    output = run_tshark([
        "-r", pcap_file,
        "-Y", "ip",
        "-T", "fields",
        "-E", "separator=|",
        "-E", "quote=d",
        "-E", "header=n",
    ] + fields)

    records = []
    for line in output.splitlines():
        parts = [p.strip('"') for p in line.split("|")]
        if len(parts) < 8:
            continue
        ts, src, dst, tcp_sp, tcp_dp, udp_sp, udp_dp, proto = parts

        src_port = int(tcp_sp) if tcp_sp else (int(udp_sp) if udp_sp else None)
        dst_port = int(tcp_dp) if tcp_dp else (int(udp_dp) if udp_dp else None)

        records.append({
            "timestamp": ts,
            "src": src,
            "dst": dst,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
        })

    print(f"  Found {len(records)} connection records.")
    return records


def extract_http(pcap_file: str) -> list[dict]:
    """Extract HTTP request hosts and paths (unencrypted only)."""
    print("\n[*] Extracting HTTP records...")
    fields = [
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "http.host",
        "-e", "http.request.uri",
        "-e", "http.request.method",
        "-e", "http.response.code",
    ]
    output = run_tshark([
        "-r", pcap_file,
        "-Y", "http",
        "-T", "fields",
        "-E", "separator=|",
        "-E", "quote=d",
        "-E", "header=n",
    ] + fields)

    records = []
    for line in output.splitlines():
        parts = [p.strip('"') for p in line.split("|")]
        if len(parts) < 7:
            continue
        ts, src, dst, host, uri, method, resp_code = parts
        if not host and not uri:
            continue
        records.append({
            "timestamp": ts,
            "src": src,
            "dst": dst,
            "host": host or None,
            "uri": uri or None,
            "method": method or None,
            "response_code": resp_code or None,
        })

    print(f"  Found {len(records)} HTTP records.")
    return records


def extract_ssdp_mdns(pcap_file: str) -> dict:
    """Check for mDNS and SSDP/UPnP traffic."""
    print("\n[*] Checking for mDNS / SSDP...")
    results = {"mdns_packets": 0, "ssdp_packets": 0}

    for proto_filter, key in [("mdns", "mdns_packets"), ("ssdp", "ssdp_packets")]:
        output = run_tshark([
            "-r", pcap_file,
            "-Y", proto_filter,
            "-T", "fields",
            "-e", "frame.number",
        ])
        count = len([l for l in output.splitlines() if l.strip()])
        results[key] = count
        print(f"  {proto_filter.upper()}: {count} packets")

    return results


def extract_rtsp(pcap_file: str) -> list[dict]:
    """Extract RTSP headers if visible."""
    print("\n[*] Checking for RTSP...")
    fields = [
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "rtsp.request.uri",
        "-e", "rtsp.method",
        "-e", "rtsp.status.code",
    ]
    output = run_tshark([
        "-r", pcap_file,
        "-Y", "rtsp",
        "-T", "fields",
        "-E", "separator=|",
        "-E", "quote=d",
        "-E", "header=n",
    ] + fields)

    records = []
    for line in output.splitlines():
        parts = [p.strip('"') for p in line.split("|")]
        if len(parts) < 6:
            continue
        ts, src, dst, uri, method, status = parts
        if not uri and not method:
            continue
        records.append({
            "timestamp": ts,
            "src": src,
            "dst": dst,
            "uri": uri or None,
            "method": method or None,
            "status_code": status or None,
        })

    print(f"  Found {len(records)} RTSP records.")
    return records


# ---------------------------------------------------------------------------
# Analysis & summarization
# ---------------------------------------------------------------------------

def build_endpoint_summary(connections: list[dict]) -> dict:
    """
    For each known device, list the remote endpoints it contacted,
    grouped by destination IP and port.
    """
    # { src_device_label: { dst_ip: { port: count } } }
    summary: dict = {}

    for rec in connections:
        src, dst = rec["src"], rec["dst"]
        dst_port = rec["dst_port"]

        # Only count traffic FROM known camera / phone
        device = None
        if src in ("192.168.1.122", "192.168.1.241"):
            device = KNOWN_DEVICES[src]
        else:
            continue

        if device not in summary:
            summary[device] = {}

        remote_ip = dst
        if remote_ip not in summary[device]:
            summary[device][remote_ip] = {}

        port_key = str(dst_port) if dst_port else "unknown"
        summary[device][remote_ip][port_key] = summary[device][remote_ip].get(port_key, 0) + 1

    # Convert to sorted list for readability
    result = {}
    for device, endpoints in summary.items():
        result[device] = []
        for ip, ports in sorted(endpoints.items(), key=lambda x: sum(x[1].values()), reverse=True):
            result[device].append({
                "remote_ip": ip,
                "is_local": is_local(ip),
                "known_label": KNOWN_DEVICES.get(ip, "unknown"),
                "ports": {
                    p: {"count": c, "probable_protocol": guess_protocol(int(p)) if p.isdigit() else "unknown"}
                    for p, c in sorted(ports.items(), key=lambda x: x[1], reverse=True)
                },
            })
    return result


def build_port_summary(connections: list[dict]) -> dict:
    """Aggregate destination port counts across all traffic."""
    port_counts: dict[str, int] = defaultdict(int)
    for rec in connections:
        if rec["dst_port"]:
            key = str(rec["dst_port"])
            port_counts[key] += 1

    sorted_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)
    return {
        port: {
            "count": count,
            "probable_protocol": guess_protocol(int(port)) if port.isdigit() else "unknown",
        }
        for port, count in sorted_ports
    }


def build_timeline(connections: list[dict], dns_records: list[dict]) -> list[dict]:
    """Build a time-ordered list of notable events."""
    events = []

    for rec in connections:
        src, dst = rec["src"], rec["dst"]
        # Only include events involving known devices
        if src not in KNOWN_DEVICES and dst not in KNOWN_DEVICES:
            continue
        if not rec["timestamp"]:
            continue
        try:
            ts = float(rec["timestamp"])
        except ValueError:
            continue

        events.append({
            "epoch": ts,
            "time": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "type": "connection",
            "src": f"{src} ({label(src)})",
            "dst": f"{dst} ({label(dst)})",
            "dst_port": rec["dst_port"],
            "probable_protocol": guess_protocol(rec["dst_port"]) if rec["dst_port"] else None,
            "transport": rec["protocol"],
        })

    for rec in dns_records:
        if not rec["timestamp"]:
            continue
        try:
            ts = float(rec["timestamp"])
        except ValueError:
            continue
        events.append({
            "epoch": ts,
            "time": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "type": "dns_query" if not rec["is_response"] else "dns_response",
            "src": f"{rec['src']} ({label(rec['src'])})",
            "query": rec["query"],
            "a_records": rec["a_records"],
        })

    events.sort(key=lambda e: e.get("epoch", 0))
    return events


def build_dns_summary(dns_records: list[dict]) -> dict:
    """Deduplicated DNS queries grouped by queried domain."""
    domains: dict = {}
    for rec in dns_records:
        name = rec["query"] or rec["response_name"]
        if not name:
            continue
        if name not in domains:
            domains[name] = {
                "query_count": 0,
                "resolved_a": set(),
                "resolved_aaaa": set(),
                "queried_by": set(),
            }
        if not rec["is_response"]:
            domains[name]["query_count"] += 1
            domains[name]["queried_by"].add(rec["src"])
        for a in rec["a_records"]:
            domains[name]["resolved_a"].add(a)
        for aaaa in rec["aaaa_records"]:
            domains[name]["resolved_aaaa"].add(aaaa)

    # Convert sets to lists for JSON serialisation
    return {
        name: {
            "query_count": data["query_count"],
            "resolved_a": sorted(data["resolved_a"]),
            "resolved_aaaa": sorted(data["resolved_aaaa"]),
            "queried_by": sorted(data["queried_by"]),
        }
        for name, data in sorted(domains.items(), key=lambda x: x[1]["query_count"], reverse=True)
    }


def cloud_relay_assessment(endpoint_summary: dict) -> str:
    """
    Heuristic: if camera/phone contact mostly non-local IPs, cloud relay is probable.
    """
    lines = []
    for device, endpoints in endpoint_summary.items():
        local_count = sum(1 for e in endpoints if e["is_local"])
        remote_count = len(endpoints) - local_count
        total = len(endpoints)
        if total == 0:
            lines.append(f"- {device}: No outbound traffic observed.")
            continue
        if remote_count > local_count:
            lines.append(
                f"- {device}: Mostly remote endpoints ({remote_count}/{total}). "
                f"**Cloud relay likely.**"
            )
        else:
            lines.append(
                f"- {device}: Mostly local endpoints ({local_count}/{total}). "
                f"Possible direct local communication."
            )
    return "\n".join(lines) if lines else "- Insufficient data for assessment."


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def build_markdown_report(
    dns_summary: dict,
    endpoint_summary: dict,
    port_summary: dict,
    rtsp_records: list[dict],
    discovery: dict,
    http_records: list[dict],
    pcap_file: str,
    run_ts: str,
) -> str:

    lines = [
        f"# IoT Camera Traffic Analysis Report",
        f"",
        f"**Capture file:** `{pcap_file}`  ",
        f"**Analysis run:** {run_ts}  ",
        f"**Analyst note:** All findings are *probable* unless labelled confirmed.",
        f"",
        f"---",
        f"",
        f"## Known Network Context",
        f"",
        f"| IP | Role |",
        f"|---|---|",
    ]
    for ip, role in KNOWN_DEVICES.items():
        lines.append(f"| `{ip}` | {role} |")

    lines += [
        f"",
        f"---",
        f"",
        f"## DNS Activity",
        f"",
        f"Top queried domains:",
        f"",
        f"| Domain | Queries | Resolved A | Queried By |",
        f"|---|---|---|---|",
    ]
    for domain, data in list(dns_summary.items())[:30]:
        a_str = ", ".join(data["resolved_a"][:3]) or "—"
        by_str = ", ".join(label(ip) for ip in data["queried_by"]) or "—"
        lines.append(f"| `{domain}` | {data['query_count']} | {a_str} | {by_str} |")

    lines += [
        f"",
        f"---",
        f"",
        f"## Endpoint Summary (Camera & Phone Outbound Traffic)",
        f"",
    ]
    for device, endpoints in endpoint_summary.items():
        lines.append(f"### {device}")
        lines.append(f"")
        if not endpoints:
            lines.append(f"_No outbound traffic observed in this capture._")
            lines.append(f"")
            continue
        lines.append(f"| Remote IP | Local? | Label | Top Ports |")
        lines.append(f"|---|---|---|---|")
        for ep in endpoints[:20]:
            ports_str = ", ".join(
                f"{p} ({v['probable_protocol']})"
                for p, v in list(ep["ports"].items())[:3]
            )
            lines.append(
                f"| `{ep['remote_ip']}` | {'yes' if ep['is_local'] else 'no'} "
                f"| {ep['known_label']} | {ports_str} |"
            )
        lines.append(f"")

    lines += [
        f"---",
        f"",
        f"## Top Destination Ports",
        f"",
        f"| Port | Protocol Guess | Packet Count |",
        f"|---|---|---|",
    ]
    for port, data in list(port_summary.items())[:20]:
        lines.append(f"| {port} | {data['probable_protocol']} | {data['count']} |")

    lines += [
        f"",
        f"---",
        f"",
        f"## Protocol-Specific Findings",
        f"",
        f"### RTSP (port 554 / 8554)",
    ]
    if rtsp_records:
        lines.append(f"RTSP traffic observed — **possible local streaming.**")
        for rec in rtsp_records[:5]:
            lines.append(f"- `{rec['src']}` → `{rec['dst']}` method={rec['method']} uri={rec['uri']}")
    else:
        lines.append(f"No RTSP traffic observed in this capture.")

    lines += [
        f"",
        f"### mDNS / SSDP Discovery",
        f"",
        f"- mDNS packets: {discovery.get('mdns_packets', 0)}",
        f"- SSDP packets: {discovery.get('ssdp_packets', 0)}",
    ]
    if discovery.get("mdns_packets", 0) > 0:
        lines.append(f"- **mDNS activity detected** — device likely advertises services locally.")
    if discovery.get("ssdp_packets", 0) > 0:
        lines.append(f"- **SSDP/UPnP activity detected** — possible UPnP service.")

    lines += [
        f"",
        f"### HTTP (Unencrypted)",
    ]
    if http_records:
        hosts = sorted({r["host"] for r in http_records if r["host"]})
        for h in hosts[:10]:
            lines.append(f"- `{h}`")
    else:
        lines.append(f"No unencrypted HTTP traffic observed.")

    lines += [
        f"",
        f"---",
        f"",
        f"## Cloud Relay Assessment",
        f"",
        cloud_relay_assessment(endpoint_summary),
        f"",
        f"---",
        f"",
        f"## Probable Next Steps",
        f"",
        f"- [ ] Run `scan_camera.sh` for TCP port enumeration of `192.168.1.122`",
        f"- [ ] If RTSP found: attempt `ffprobe rtsp://192.168.1.122:554/` (read-only probe)",
        f"- [ ] If mDNS: run `dns-sd -B _services._dns-sd._udp` to enumerate advertised services",
        f"- [ ] If HTTPS to known cloud: identify TLS SNI field for domain identification",
        f"- [ ] If ONVIF suspected (port 3702/37020): inspect WS-Discovery multicast packets",
        f"- [ ] Repeat capture with camera app performing specific actions (live view, recording, playback)",
        f"",
        f"---",
        f"",
        f"*Generated by analyze_capture.py — all protocol identifications are probabilistic.*",
    ]

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Analyze a pcapng capture and produce structured output."
    )
    parser.add_argument(
        "--file", "-f", required=True,
        help="Path to the .pcapng file to analyze",
    )
    parser.add_argument(
        "--out", "-o", default=None,
        help="Output directory (default: output/ relative to project root)",
    )
    parser.add_argument(
        "--analysis-dir", default=None,
        help="Analysis/report directory (default: analysis/ relative to project root)",
    )
    args = parser.parse_args()

    pcap_path = Path(args.file).resolve()
    if not pcap_path.exists():
        print(f"[ERROR] File not found: {pcap_path}")
        sys.exit(1)

    # Infer project root from script location
    script_dir = Path(__file__).resolve().parent
    project_root = script_dir.parent

    output_dir = Path(args.out).resolve() if args.out else project_root / "output"
    analysis_dir = Path(args.analysis_dir).resolve() if args.analysis_dir else project_root / "analysis"
    output_dir.mkdir(parents=True, exist_ok=True)
    analysis_dir.mkdir(parents=True, exist_ok=True)

    run_ts = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S")

    print("=" * 60)
    print(" IoT Camera Packet Analysis — analyze_capture.py")
    print(f" Input   : {pcap_path}")
    print(f" Output  : {output_dir}")
    print(f" Analysis: {analysis_dir}")
    print(f" Run TS  : {run_ts}")
    print("=" * 60)

    # --- Extraction ---
    dns_records     = extract_dns(str(pcap_path))
    connections     = extract_connections(str(pcap_path))
    http_records    = extract_http(str(pcap_path))
    rtsp_records    = extract_rtsp(str(pcap_path))
    discovery       = extract_ssdp_mdns(str(pcap_path))

    # --- Analysis ---
    print("\n[*] Building summaries...")
    dns_summary      = build_dns_summary(dns_records)
    endpoint_summary = build_endpoint_summary(connections)
    port_summary     = build_port_summary(connections)
    timeline         = build_timeline(connections, dns_records)

    # --- Write JSON outputs ---
    outputs = {
        output_dir / "dns_summary.json":      dns_summary,
        output_dir / "endpoint_summary.json": endpoint_summary,
        output_dir / "ports_services.json":   port_summary,
        output_dir / "timeline.json":         timeline,
    }
    for path, data in outputs.items():
        path.write_text(json.dumps(data, indent=2, default=str))
        print(f"  Wrote: {path}")

    # --- Write markdown report ---
    report = build_markdown_report(
        dns_summary, endpoint_summary, port_summary,
        rtsp_records, discovery, http_records,
        str(pcap_path), run_ts,
    )
    report_path = analysis_dir / f"report_{run_ts}.md"
    report_path.write_text(report)
    print(f"  Wrote: {report_path}")

    print("\n" + "=" * 60)
    print(" Analysis complete.")
    print(f"  DNS domains found      : {len(dns_summary)}")
    print(f"  Connection records     : {len(connections)}")
    print(f"  Timeline events        : {len(timeline)}")
    print(f"  RTSP records           : {len(rtsp_records)}")
    print(f"  mDNS packets           : {discovery.get('mdns_packets', 0)}")
    print(f"  SSDP packets           : {discovery.get('ssdp_packets', 0)}")
    print("=" * 60)


if __name__ == "__main__":
    main()
