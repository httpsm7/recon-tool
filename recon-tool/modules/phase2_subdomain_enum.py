"""
Phase 2 – Subdomain Enumeration
Input:  validated_scope.txt
Output: subdomains.txt
"""

import subprocess
import socket
from modules.base_module import BaseModule


class Phase2SubdomainEnum(BaseModule):

    # Common passive subdomain sources (built-in DNS brute)
    COMMON_PREFIXES = [
        "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "cpanel",
        "whm", "admin", "portal", "api", "dev", "staging", "test", "uat",
        "app", "apps", "mobile", "m", "secure", "vpn", "remote", "citrix",
        "blog", "shop", "store", "cdn", "static", "media", "assets",
        "files", "docs", "help", "support", "status", "monitor",
        "git", "gitlab", "github", "jenkins", "jira", "confluence",
        "beta", "alpha", "demo", "sandbox", "internal", "intranet",
        "ns1", "ns2", "mx", "mx1", "mx2", "smtp1", "smtp2",
        "db", "database", "mysql", "postgres", "redis", "elastic",
        "auth", "login", "sso", "oauth", "accounts", "account",
        "dashboard", "panel", "manage", "management", "console"
    ]

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 2
        self.phase_name = "Subdomain Enumeration"
        self.input_file = "validated_scope.txt"
        self.output_file = "subdomains.txt"

    def _run_subfinder(self, domain: str) -> list:
        """Run subfinder if available."""
        try:
            result = subprocess.run(
                ["subfinder", "-d", domain, "-silent"],
                capture_output=True, text=True, timeout=60
            )
            subs = [l.strip() for l in result.stdout.splitlines() if l.strip()]
            self.logger.info(f"subfinder found {len(subs)} subdomains for {domain}")
            return subs
        except (FileNotFoundError, subprocess.TimeoutExpired):
            self.logger.warning("subfinder not available, skipping")
            return []

    def _dns_bruteforce(self, domain: str) -> list:
        """Basic DNS brute force using common prefixes."""
        found = []
        self.logger.info(f"DNS brute forcing {domain} with {len(self.COMMON_PREFIXES)} prefixes...")
        for prefix in self.COMMON_PREFIXES:
            subdomain = f"{prefix}.{domain}"
            try:
                socket.setdefaulttimeout(self.config.get('timeouts', {}).get('dns_timeout', 3))
                socket.gethostbyname(subdomain)
                found.append(subdomain)
                self.logger.debug(f"[FOUND] {subdomain}")
            except socket.error:
                pass
        self.logger.info(f"DNS brute force found {len(found)} subdomains for {domain}")
        return found

    def _is_wildcard(self, domain: str) -> bool:
        """Check if domain has wildcard DNS."""
        test_sub = f"definitely-does-not-exist-12345xyz.{domain}"
        try:
            socket.gethostbyname(test_sub)
            return True
        except socket.error:
            return False

    def execute(self):
        domains = self.read_input(self.input_file)
        self.logger.info(f"Enumerating subdomains for {len(domains)} domains")

        all_subdomains = set()

        for domain in domains:
            # Skip wildcard entries for enumeration
            if domain.startswith("*."):
                domain = domain[2:]

            # Add base domain itself
            all_subdomains.add(domain)

            # Check wildcard
            if self._is_wildcard(domain):
                self.logger.warning(f"Wildcard DNS detected for {domain} - brute force results may be unreliable")

            # Try subfinder (external tool)
            if self.config.get('tools', {}).get('use_subfinder', False):
                subs = self._run_subfinder(domain)
                all_subdomains.update(subs)

            # Built-in DNS brute force
            subs = self._dns_bruteforce(domain)
            all_subdomains.update(subs)

        result = sorted(all_subdomains)
        self.write_output(self.output_file, result)
        self.records_processed = len(result)

        self.logger.info(f"Total unique subdomains found: {len(result)}")
        return True
