"""
Phase 7 – Service Fingerprinting
Input:  open_ports.txt
Output: services.json
"""

import socket
import json
from modules.base_module import BaseModule


class Phase7ServiceFingerprint(BaseModule):

    PORT_SERVICE_MAP = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
        443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
        8443: "HTTPS-Alt", 9200: "Elasticsearch",
        27017: "MongoDB", 11211: "Memcached",
        2375: "Docker", 2376: "Docker-TLS",
        9090: "Prometheus", 4848: "GlassFish",
        7001: "WebLogic", 7002: "WebLogic-SSL",
    }

    BANNER_PORTS = [21, 22, 25, 110, 143, 8080, 3306, 5432, 6379, 9200, 27017]

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 7
        self.phase_name = "Service Fingerprinting"
        self.input_file = "open_ports.txt"
        self.output_file = "services.json"
        self.timeout = config.get('timeouts', {}).get('port_timeout', 3)

    def _grab_banner(self, ip: str, port: int) -> str:
        """Attempt passive banner grab."""
        if port not in self.BANNER_PORTS:
            return ""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            return banner[:200]  # Limit banner size
        except Exception:
            return ""

    def _detect_version(self, banner: str) -> str:
        """Extract version hint from banner."""
        import re
        version_patterns = [
            r'(\d+\.\d+[\.\d]*)',
            r'([Vv]ersion[:\s]+[\w\.]+)',
            r'([Ss]erver[:\s]+[\w\.\/]+)',
        ]
        for pattern in version_patterns:
            match = re.search(pattern, banner)
            if match:
                return match.group(1)
        return "unknown"

    def execute(self):
        port_lines = self.read_input(self.input_file)
        self.logger.info(f"Fingerprinting {len(port_lines)} open ports...")

        services = []

        for line in port_lines:
            parts = line.split(':')
            if len(parts) != 2:
                continue
            ip, port_str = parts
            try:
                port = int(port_str)
            except ValueError:
                continue

            service_name = self.PORT_SERVICE_MAP.get(port, "Unknown")
            banner = self._grab_banner(ip, port)
            version = self._detect_version(banner) if banner else "unknown"

            entry = {
                "ip": ip,
                "port": port,
                "service": service_name,
                "banner": banner,
                "version": version,
                "risk_flag": self._assess_risk(port, service_name)
            }
            services.append(entry)
            self.logger.debug(f"[SERVICE] {ip}:{port} -> {service_name} ({version})")

        self.write_output(self.output_file, services, mode="json")
        self.records_processed = len(services)
        self.logger.info(f"Service fingerprinting complete: {len(services)} entries")
        return True

    def _assess_risk(self, port: int, service: str) -> str:
        """Quick risk flag for dangerous services."""
        high_risk = [23, 3389, 5900, 2375, 6379, 27017, 11211, 9200]
        medium_risk = [21, 22, 3306, 5432, 4848, 7001]
        if port in high_risk:
            return "HIGH"
        if port in medium_risk:
            return "MEDIUM"
        return "LOW"
