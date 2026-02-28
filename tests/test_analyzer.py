import unittest
from datetime import datetime, timezone, timedelta

from src.analyzer import analyze_flows, detect_beaconing, detect_port_scans


class AnalyzerTests(unittest.TestCase):
    def test_port_scan_detection(self):
        flows = []
        for port in range(1, 20):
            flows.append(
                {
                    "timestamp": datetime.now(timezone.utc),
                    "src_ip": "10.0.0.9",
                    "dst_ip": "172.16.0.5",
                    "dst_port": port,
                    "protocol": "TCP",
                    "bytes": 50,
                }
            )
        findings = detect_port_scans(flows, threshold_ports=15)
        self.assertEqual(len(findings), 1)

    def test_beaconing_detection(self):
        base = datetime(2026, 2, 20, 10, 0, 0, tzinfo=timezone.utc)
        flows = []
        for i in range(6):
            flows.append(
                {
                    "timestamp": base + timedelta(seconds=i * 60),
                    "src_ip": "10.0.0.20",
                    "dst_ip": "198.51.100.44",
                    "dst_port": 443,
                    "protocol": "TCP",
                    "bytes": 90,
                }
            )
        findings = detect_beaconing(flows, min_events=5, max_std_seconds=1.0)
        self.assertEqual(len(findings), 1)

    def test_overall_analysis(self):
        flows = [
            {
                "timestamp": datetime.now(timezone.utc),
                "src_ip": "10.0.0.1",
                "dst_ip": "1.1.1.1",
                "dst_port": 53,
                "protocol": "UDP",
                "bytes": 500,
            },
            {
                "timestamp": datetime.now(timezone.utc),
                "src_ip": "10.0.0.1",
                "dst_ip": "8.8.8.8",
                "dst_port": 53,
                "protocol": "UDP",
                "bytes": 400,
            },
        ]
        report = analyze_flows(flows)
        self.assertEqual(report["flow_count"], 2)
        self.assertEqual(report["top_talkers"][0]["src_ip"], "10.0.0.1")


if __name__ == "__main__":
    unittest.main()
