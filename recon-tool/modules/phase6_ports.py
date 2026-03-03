"""
Phase 6 – Port Exposure Detection
Input:  resolved_ips.txt
Output: open_ports.txt (format: ip:port)
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from modules.base_module import BaseModule


class Phase6PortExposure(BaseModule):

    # Common ports to check (non-intrusive list)
    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
        443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
        8443, 8888, 9200, 27017, 5432, 6379, 11211,
        8000, 8001, 8008, 8081, 8082, 8083, 8084, 8085,
        4443, 4444, 9090, 9443, 10000, 2181, 2375, 2376,
        4848, 7001, 7002, 9000, 9001, 7070, 7443
    ]

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 6
        self.phase_name = "Port Exposure"
        self.input_file = "resolved_ips.txt"
        self.output_file = "open_ports.txt"
        self.timeout = config.get('timeouts', {}).get('port_timeout', 3)
        self.threads = config.get('rate_limits', {}).get('concurrent_threads', 50)

    def _extract_ips(self, lines: list) -> list:
        """Extract unique IPs from subdomain:ip format."""
        ips = set()
        for line in lines:
            parts = line.split(':')
            if len(parts) >= 2:
                ip = parts[-1].strip()
                if ip:
                    ips.add(ip)
        return list(ips)

    def _scan_port(self, ip: str, port: int) -> tuple | None:
        """Check if a single port is open."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                return (ip, port)
        except Exception:
            pass
        return None

    def execute(self):
        raw_lines = self.read_input(self.input_file)
        ips = self._extract_ips(raw_lines)
        self.logger.info(f"Scanning {len(ips)} IPs across {len(self.COMMON_PORTS)} common ports...")

        open_ports = []
        tasks = [(ip, port) for ip in ips for port in self.COMMON_PORTS]
        self.logger.info(f"Total scan tasks: {len(tasks)}")

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._scan_port, ip, port): (ip, port) for ip, port in tasks}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    ip, port = result
                    open_ports.append(f"{ip}:{port}")
                    self.logger.debug(f"[OPEN] {ip}:{port}")

        open_ports.sort()
        self.write_output(self.output_file, open_ports)
        self.records_processed = len(open_ports)
        self.logger.info(f"Open ports discovered: {len(open_ports)}")
        return True
