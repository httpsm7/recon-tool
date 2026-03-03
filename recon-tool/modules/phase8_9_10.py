"""
Phase 8 – OS Fingerprinting (Passive)
Input:  services.json
Output: os_detection.json
"""

import json
from modules.base_module import BaseModule


class Phase8OSFingerprint(BaseModule):

    OS_HINTS = {
        "Ubuntu": ["ubuntu", "debian"],
        "CentOS/RHEL": ["centos", "red hat", "rhel", "fedora"],
        "Windows Server": ["windows", "microsoft", "iis", "asp.net"],
        "FreeBSD": ["freebsd"],
        "macOS/Darwin": ["darwin", "macos"],
        "Alpine Linux": ["alpine"],
        "Nginx on Linux": ["nginx"],
        "Apache on Linux": ["apache"],
    }

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 8
        self.phase_name = "OS Fingerprinting"
        self.input_file = "services.json"
        self.output_file = "os_detection.json"

    def _infer_os(self, services: list) -> str:
        """Infer OS from service banners."""
        combined = ' '.join(
            (s.get('banner', '') + ' ' + s.get('version', '')).lower()
            for s in services
        )
        for os_name, keywords in self.OS_HINTS.items():
            if any(kw in combined for kw in keywords):
                return os_name
        return "Unknown"

    def execute(self):
        output_path = self.output_dir / self.input_file
        with open(output_path, 'r') as f:
            services = json.load(f)

        ip_services = {}
        for svc in services:
            ip = svc['ip']
            ip_services.setdefault(ip, []).append(svc)

        results = []
        for ip, svcs in ip_services.items():
            os_guess = self._infer_os(svcs)
            results.append({
                "ip": ip,
                "inferred_os": os_guess,
                "confidence": "low",
                "method": "passive_banner_analysis",
                "services_analyzed": len(svcs)
            })
            self.logger.debug(f"[OS] {ip} -> {os_guess}")

        self.write_output(self.output_file, results, mode="json")
        self.records_processed = len(results)
        self.logger.info(f"OS fingerprinting complete for {len(results)} IPs")
        return True


# ============================================================

"""
Phase 9 – HTTP Headers Analysis
Input:  alive_hosts.txt
Output: headers.json
"""

import urllib.request
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed


class Phase9HTTPHeaders(BaseModule):

    SECURITY_HEADERS = [
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "x-xss-protection",
        "referrer-policy",
        "permissions-policy",
        "access-control-allow-origin",
        "server",
        "x-powered-by",
        "set-cookie",
    ]

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 9
        self.phase_name = "HTTP Headers Analysis"
        self.input_file = "alive_hosts.txt"
        self.output_file = "headers.json"
        self.timeout = config.get('timeouts', {}).get('http_timeout', 10)
        self.threads = config.get('rate_limits', {}).get('concurrent_threads', 20)

    def _fetch_headers(self, url: str) -> dict | None:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 ReconTool/1.0'})
            ctx = ssl_ctx if url.startswith('https') else None
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                headers = dict(resp.headers)
                return {
                    "url": url,
                    "status_code": resp.status,
                    "headers": {k.lower(): v for k, v in headers.items()},
                    "missing_security_headers": self._find_missing(headers),
                    "exposed_info": self._find_exposed(headers),
                    "cors_issues": self._check_cors(headers)
                }
        except Exception as e:
            return None

    def _find_missing(self, headers: dict) -> list:
        headers_lower = {k.lower() for k in headers}
        required = [
            "strict-transport-security", "content-security-policy",
            "x-content-type-options", "x-frame-options", "referrer-policy"
        ]
        return [h for h in required if h not in headers_lower]

    def _find_exposed(self, headers: dict) -> dict:
        exposed = {}
        headers_lower = {k.lower(): v for k, v in headers.items()}
        for key in ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]:
            if key in headers_lower:
                exposed[key] = headers_lower[key]
        return exposed

    def _check_cors(self, headers: dict) -> dict:
        headers_lower = {k.lower(): v for k, v in headers.items()}
        cors = {}
        acao = headers_lower.get("access-control-allow-origin", "")
        if acao == "*":
            cors["issue"] = "wildcard_cors"
            cors["severity"] = "medium"
            cors["value"] = acao
        elif acao:
            cors["value"] = acao
        return cors

    def execute(self):
        hosts = self.read_input(self.input_file)
        self.logger.info(f"Analyzing headers for {len(hosts)} hosts...")

        results = []
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._fetch_headers, url): url for url in hosts}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
                    self.logger.debug(f"[HEADERS] {result['url']} -> {len(result['missing_security_headers'])} missing")

        self.write_output(self.output_file, results, mode="json")
        self.records_processed = len(results)
        self.logger.info(f"Header analysis complete: {len(results)} hosts")
        return True


# ============================================================

"""
Phase 10 – TLS Configuration Analysis
Input:  alive_hosts.txt
Output: tls_report.json
"""

import ssl
import socket
from datetime import datetime


class Phase10TLSConfig(BaseModule):

    WEAK_CIPHERS = [
        "RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5"
    ]

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 10
        self.phase_name = "TLS Configuration Analysis"
        self.input_file = "alive_hosts.txt"
        self.output_file = "tls_report.json"

    def _analyze_tls(self, url: str) -> dict | None:
        if not url.startswith('https://'):
            return {"url": url, "tls": False, "issue": "HTTP only - no TLS"}

        host = url.replace('https://', '').split('/')[0]
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, 443), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol = ssock.version()

                    # Parse expiry
                    expiry_str = cert.get('notAfter', '')
                    expiry = None
                    days_remaining = None
                    if expiry_str:
                        try:
                            expiry = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
                            days_remaining = (expiry - datetime.utcnow()).days
                        except Exception:
                            pass

                    # Issuer
                    issuer_raw = dict(x[0] for x in cert.get('issuer', []))
                    issuer = issuer_raw.get('organizationName', 'Unknown')

                    # Subject
                    subject_raw = dict(x[0] for x in cert.get('subject', []))
                    subject = subject_raw.get('commonName', host)

                    # Weak cipher check
                    cipher_name = cipher[0] if cipher else ""
                    weak = any(w in cipher_name for w in self.WEAK_CIPHERS)

                    issues = []
                    if days_remaining is not None and days_remaining < 30:
                        issues.append(f"Certificate expires in {days_remaining} days")
                    if weak:
                        issues.append(f"Weak cipher: {cipher_name}")
                    if protocol in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']:
                        issues.append(f"Deprecated protocol: {protocol}")

                    return {
                        "url": url,
                        "host": host,
                        "tls": True,
                        "protocol": protocol,
                        "cipher": cipher_name,
                        "issuer": issuer,
                        "subject": subject,
                        "expiry": expiry_str,
                        "days_remaining": days_remaining,
                        "weak_cipher": weak,
                        "issues": issues,
                        "severity": "high" if issues else "info"
                    }
        except Exception as e:
            return {"url": url, "host": host, "tls": False, "error": str(e)}

    def execute(self):
        hosts = self.read_input(self.input_file)
        self.logger.info(f"Analyzing TLS for {len(hosts)} hosts...")

        results = []
        for url in hosts:
            result = self._analyze_tls(url)
            if result:
                results.append(result)
                issues = result.get('issues', [])
                if issues:
                    self.logger.warning(f"[TLS ISSUES] {url}: {issues}")
                else:
                    self.logger.debug(f"[TLS OK] {url}")

        self.write_output(self.output_file, results, mode="json")
        self.records_processed = len(results)

        issues_count = sum(1 for r in results if r.get('issues'))
        self.logger.info(f"TLS analysis complete: {len(results)} hosts, {issues_count} with issues")
        return True
