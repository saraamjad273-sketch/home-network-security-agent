"""
Home Network Security Agent
Author: Sara Ali
Date: December 2025

Performs real network discovery and port scanning
using Nmap on authorized home networks only.
"""

import nmap
import datetime
from pathlib import Path

# ---------------- CONFIG ----------------
NETWORK_RANGE = "192.168.1.0/24"   # Change if needed
COMMON_IOT_PORTS = [21, 22, 23, 80, 443, 554, 8080]
REPORT_DIR = "reports"
# ----------------------------------------


class HomeNetworkSecurityAgent:
    def __init__(self, network):
        self.network = network
        self.scanner = nmap.PortScanner()
        self.devices = []

    def discover_devices(self):
        print(f"[*] Discovering devices on {self.network}")
        self.scanner.scan(hosts=self.network, arguments="-sn")

        for host in self.scanner.all_hosts():
            self.devices.append({
                "ip": host,
                "hostname": self.scanner[host].hostname(),
                "ports": [],
                "issues": []
            })

        print(f"[+] Found {len(self.devices)} devices")

    def scan_ports(self):
        for device in self.devices:
            ip = device["ip"]
            print(f"[*] Scanning ports on {ip}")
            self.scanner.scan(ip, arguments="-Pn -T4")

            if "tcp" in self.scanner[ip]:
                for port, data in self.scanner[ip]["tcp"].items():
                    if data["state"] == "open":
                        device["ports"].append(port)

                        if port in COMMON_IOT_PORTS:
                            device["issues"].append(
                                f"Common service exposed on port {port}"
                            )

    def analyze_security(self):
        for device in self.devices:
            if any(p in device["ports"] for p in [21, 23]):
                device["issues"].append(
                    "Insecure legacy service detected (FTP/Telnet)"
                )
            if 80 in device["ports"] and 443 not in device["ports"]:
                device["issues"].append(
                    "Unencrypted HTTP service without HTTPS"
                )

    def generate_report(self):
        Path(REPORT_DIR).mkdir(exist_ok=True)
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = Path(REPORT_DIR) / f"network_report_{timestamp}.txt"

        with open(path, "w") as f:
            f.write("HOME NETWORK SECURITY REPORT\n")
            f.write("=" * 60 + "\n")
            f.write(f"Scan Date: {datetime.datetime.now()}\n")
            f.write(f"Network: {self.network}\n\n")

            for d in self.devices:
                f.write(f"Device: {d['ip']} ({d['hostname']})\n")
                f.write(f"Open Ports: {d['ports']}\n")
                if d["issues"]:
                    f.write("Issues:\n")
                    for issue in d["issues"]:
                        f.write(f"  - {issue}\n")
                else:
                    f.write("No obvious issues detected\n")
                f.write("\n")

            f.write("RECOMMENDATIONS\n")
            f.write("- Change default passwords\n")
            f.write("- Disable unused services\n")
            f.write("- Isolate IoT devices\n")
            f.write("- Keep firmware updated\n")

        print(f"[+] Report saved to {path}")

    def run(self):
        self.discover_devices()
        self.scan_ports()
        self.analyze_security()
        self.generate_report()


if __name__ == "__main__":
    agent = HomeNetworkSecurityAgent(NETWORK_RANGE)
    agent.run()

