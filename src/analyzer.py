import csv
import json
from collections import Counter, defaultdict
from datetime import datetime
from statistics import pstdev
from typing import Dict, List


def parse_flows(path: str) -> List[Dict]:
    flows = []
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            flows.append(
                {
                    "timestamp": datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00")),
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "dst_port": int(row["dst_port"]),
                    "protocol": row["protocol"],
                    "bytes": int(row["bytes"]),
                }
            )
    return flows


def top_talkers(flows: List[Dict], limit: int = 5) -> List[Dict]:
    byte_totals = Counter()
    for flow in flows:
        byte_totals[flow["src_ip"]] += flow["bytes"]

    return [{"src_ip": ip, "bytes": total} for ip, total in byte_totals.most_common(limit)]


def detect_port_scans(flows: List[Dict], threshold_ports: int = 15) -> List[Dict]:
    ports_per_src_dst = defaultdict(lambda: defaultdict(set))
    for flow in flows:
        ports_per_src_dst[flow["src_ip"]][flow["dst_ip"]].add(flow["dst_port"])

    findings = []
    for src_ip, dst_map in ports_per_src_dst.items():
        for dst_ip, ports in dst_map.items():
            if len(ports) >= threshold_ports:
                findings.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "unique_ports": len(ports),
                        "label": "possible_port_scan",
                    }
                )
    return findings


def detect_beaconing(flows: List[Dict], min_events: int = 5, max_std_seconds: float = 3.0) -> List[Dict]:
    grouped = defaultdict(list)
    for flow in flows:
        key = (flow["src_ip"], flow["dst_ip"], flow["dst_port"])
        grouped[key].append(flow["timestamp"])

    findings = []
    for (src_ip, dst_ip, dst_port), times in grouped.items():
        times = sorted(times)
        if len(times) < min_events:
            continue

        gaps = []
        for idx in range(1, len(times)):
            gaps.append((times[idx] - times[idx - 1]).total_seconds())

        if not gaps:
            continue

        std_dev = pstdev(gaps)
        if std_dev <= max_std_seconds:
            findings.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "events": len(times),
                    "interval_stddev_seconds": round(std_dev, 2),
                    "label": "possible_beaconing",
                }
            )

    return findings


def analyze_flows(flows: List[Dict]) -> Dict:
    return {
        "flow_count": len(flows),
        "top_talkers": top_talkers(flows),
        "port_scan_findings": detect_port_scans(flows),
        "beaconing_findings": detect_beaconing(flows),
    }


def format_report(report: Dict) -> str:
    return json.dumps(report, indent=2)
