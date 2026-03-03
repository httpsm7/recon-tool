"""
Phase 4 – DNS Analysis
Input:  deduplicated_subdomains.txt
Output: resolved_ips.txt (format: subdomain:ip)
"""

import socket
import json
from collections import defaultdict
from modules.base_module import BaseModule


class Phase4DNSAnalysis(BaseModule):

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 4
        self.phase_name = "DNS Analysis"
        self.input_file = "deduplicated_subdomains.txt"
        self.output_file = "resolved_ips.txt"
        self.output_file_json = "dns_map.json"

    def _resolve(self, subdomain: str) -> list:
        """Resolve subdomain to IP addresses."""
        try:
            socket.setdefaulttimeout(self.config.get('timeouts', {}).get('dns_timeout', 5))
            results = socket.getaddrinfo(subdomain, None)
            ips = list(set(r[4][0] for r in results))
            return ips
        except Exception:
            return []

    def execute(self):
        subdomains = self.read_input(self.input_file)
        self.logger.info(f"Resolving {len(subdomains)} subdomains...")

        resolved_lines = []
        dns_map = {}
        ip_to_domains = defaultdict(list)

        for sub in subdomains:
            ips = self._resolve(sub)
            if ips:
                dns_map[sub] = ips
                for ip in ips:
                    resolved_lines.append(f"{sub}:{ip}")
                    ip_to_domains[ip].append(sub)
                self.logger.debug(f"[RESOLVED] {sub} -> {ips}")
            else:
                self.logger.debug(f"[UNRESOLVED] {sub}")

        # Detect shared infrastructure
        shared_infra = {ip: domains for ip, domains in ip_to_domains.items() if len(domains) > 1}
        if shared_infra:
            self.logger.info(f"Shared infrastructure detected on {len(shared_infra)} IPs")

        # Write plain text: subdomain:ip
        self.write_output(self.output_file, resolved_lines)

        # Write detailed JSON map
        full_map = {
            "dns_map": dns_map,
            "ip_to_domains": dict(ip_to_domains),
            "shared_infrastructure": shared_infra,
            "stats": {
                "total_subdomains": len(subdomains),
                "resolved": len(dns_map),
                "unresolved": len(subdomains) - len(dns_map),
                "unique_ips": len(ip_to_domains)
            }
        }
        self.write_output(self.output_file_json, full_map, mode="json")

        self.records_processed = len(resolved_lines)
        self.logger.info(
            f"Resolved: {len(dns_map)} | "
            f"Unresolved: {len(subdomains) - len(dns_map)} | "
            f"Unique IPs: {len(ip_to_domains)}"
        )
        return True
