"""
Phase 11 – Directory Exposure
Phase 12 – Response Analysis
Phase 13-24 – Security Findings Generation
"""

import urllib.request
import urllib.error
import ssl
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter
from modules.base_module import BaseModule


# ============================================================
# Phase 11 – Directory Exposure
# ============================================================

class Phase11DirectoryExposure(BaseModule):

    COMMON_PATHS = [
        "/.git/config", "/.env", "/.htaccess", "/web.config",
        "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
        "/phpinfo.php", "/info.php", "/test.php",
        "/admin", "/admin/", "/administrator", "/wp-admin",
        "/wp-login.php", "/login", "/login.php", "/dashboard",
        "/api", "/api/v1", "/api/v2", "/api/docs", "/swagger.json",
        "/swagger-ui.html", "/openapi.json", "/.well-known/security.txt",
        "/backup", "/backup.zip", "/backup.tar.gz", "/db.sql",
        "/config.php", "/config.yml", "/config.yaml", "/settings.py",
        "/.DS_Store", "/server-status", "/server-info",
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
        "/console", "/phpmyadmin", "/adminer.php",
        "/_debugbar", "/debug", "/trace",
        "/v1/api-docs", "/v2/api-docs",
    ]

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 11
        self.phase_name = "Directory Exposure"
        self.input_file = "alive_hosts.txt"
        self.output_file = "directories.txt"
        self.timeout = config.get('timeouts', {}).get('http_timeout', 10)
        self.threads = config.get('rate_limits', {}).get('concurrent_threads', 20)

    def _check_path(self, base_url: str, path: str) -> dict | None:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        url = base_url.rstrip('/') + path
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 ReconTool/1.0'})
            ctx = ssl_ctx if url.startswith('https') else None
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                if resp.status in [200, 201, 204, 301, 302, 403]:
                    return {
                        "url": url,
                        "status": resp.status,
                        "interesting": resp.status in [200, 201, 204]
                    }
        except urllib.error.HTTPError as e:
            if e.code == 403:
                return {"url": url, "status": 403, "interesting": True}
        except Exception:
            pass
        return None

    def execute(self):
        hosts = self.read_input(self.input_file)
        self.logger.info(f"Checking {len(self.COMMON_PATHS)} paths on {len(hosts)} hosts...")

        found = []
        tasks = [(host, path) for host in hosts for path in self.COMMON_PATHS]

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._check_path, host, path): (host, path) for host, path in tasks}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    found.append(result['url'])
                    self.logger.debug(f"[FOUND] {result['url']} [{result['status']}]")

        found.sort()
        self.write_output(self.output_file, found)
        self.records_processed = len(found)
        self.logger.info(f"Directory exposure: {len(found)} paths discovered")
        return True


# ============================================================
# Phase 12 – Response Analysis
# ============================================================

class Phase12ResponseAnalysis(BaseModule):

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 12
        self.phase_name = "Response Analysis"
        self.input_file = "alive_hosts.txt"
        self.output_file = "response_patterns.json"
        self.timeout = config.get('timeouts', {}).get('http_timeout', 10)

    def _analyze_response(self, url: str) -> dict | None:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 ReconTool/1.0'})
            ctx = ssl_ctx if url.startswith('https') else None
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                body = resp.read(4096).decode('utf-8', errors='ignore')
                redirect_chain = [url]
                final_url = resp.geturl()
                if final_url != url:
                    redirect_chain.append(final_url)
                return {
                    "url": url,
                    "final_url": final_url,
                    "status_code": resp.status,
                    "content_length": len(body),
                    "redirect_count": len(redirect_chain) - 1,
                    "redirect_chain": redirect_chain,
                    "tech_hints": self._detect_tech(body, dict(resp.headers))
                }
        except Exception:
            return None

    def _detect_tech(self, body: str, headers: dict) -> list:
        hints = []
        tech_patterns = {
            "WordPress": ["wp-content", "wp-includes", "wordpress"],
            "React": ["react.js", "__react", "data-reactroot"],
            "Angular": ["ng-version", "angular"],
            "Laravel": ["laravel_session", "laravel"],
            "Django": ["csrfmiddlewaretoken", "django"],
            "Express.js": ["express"],
            "Spring Boot": ["spring", "x-application-context"],
        }
        body_lower = body.lower()
        for tech, patterns in tech_patterns.items():
            if any(p in body_lower for p in patterns):
                hints.append(tech)
        # Check server header
        server = headers.get('Server', headers.get('server', ''))
        if server:
            hints.append(f"Server: {server}")
        return hints

    def execute(self):
        hosts = self.read_input(self.input_file)
        self.logger.info(f"Analyzing response patterns for {len(hosts)} hosts...")

        results = []
        for url in hosts:
            result = self._analyze_response(url)
            if result:
                results.append(result)

        self.write_output(self.output_file, results, mode="json")
        self.records_processed = len(results)
        self.logger.info(f"Response analysis complete: {len(results)} hosts")
        return True


# ============================================================
# Phase 13-24 – Security Findings Generator
# ============================================================

class Phase13to24SecurityFindings(BaseModule):
    """
    Aggregates all previous phase outputs to generate structured security findings.
    Covers: CORS, Missing Headers, TLS, Exposed Services, Config Exposure, etc.
    """

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 13
        self.phase_name = "Security Findings Aggregation"
        self.output_file = "findings.json"

    def _load_json_safe(self, filename: str) -> list | dict:
        path = self.output_dir / filename
        if not path.exists():
            return []
        with open(path, 'r') as f:
            return json.load(f)

    def _check_cors(self, headers_data: list) -> list:
        findings = []
        for entry in headers_data:
            cors = entry.get('cors_issues', {})
            if cors.get('issue') == 'wildcard_cors':
                findings.append({
                    "type": "misconfiguration",
                    "category": "CORS",
                    "severity": "medium",
                    "asset": entry.get('url', ''),
                    "evidence": f"Access-Control-Allow-Origin: *",
                    "impact": "Any domain can make cross-origin requests, potentially exposing sensitive data",
                    "remediation": "Restrict CORS to specific trusted origins"
                })
        return findings

    def _check_missing_headers(self, headers_data: list) -> list:
        findings = []
        header_severity = {
            "strict-transport-security": "high",
            "content-security-policy": "medium",
            "x-content-type-options": "low",
            "x-frame-options": "medium",
            "referrer-policy": "low"
        }
        for entry in headers_data:
            for missing in entry.get('missing_security_headers', []):
                findings.append({
                    "type": "misconfiguration",
                    "category": "Missing Security Header",
                    "severity": header_severity.get(missing, "low"),
                    "asset": entry.get('url', ''),
                    "evidence": f"Header '{missing}' is absent",
                    "impact": f"Missing {missing} increases attack surface",
                    "remediation": f"Add {missing} to server response headers"
                })
        return findings

    def _check_exposed_info(self, headers_data: list) -> list:
        findings = []
        for entry in headers_data:
            exposed = entry.get('exposed_info', {})
            for header, value in exposed.items():
                findings.append({
                    "type": "information_disclosure",
                    "category": "Server Info Exposure",
                    "severity": "low",
                    "asset": entry.get('url', ''),
                    "evidence": f"{header}: {value}",
                    "impact": "Reveals technology stack to attackers",
                    "remediation": f"Remove or obfuscate the '{header}' header"
                })
        return findings

    def _check_tls_issues(self, tls_data: list) -> list:
        findings = []
        for entry in tls_data:
            for issue in entry.get('issues', []):
                findings.append({
                    "type": "misconfiguration",
                    "category": "TLS Configuration",
                    "severity": "high" if "expires" in issue.lower() or "deprecated" in issue.lower() else "medium",
                    "asset": entry.get('url', ''),
                    "evidence": issue,
                    "impact": "TLS misconfiguration can enable MITM attacks",
                    "remediation": "Update TLS configuration to use strong ciphers and valid certificates"
                })
            if not entry.get('tls', True):
                findings.append({
                    "type": "misconfiguration",
                    "category": "No TLS",
                    "severity": "high",
                    "asset": entry.get('url', ''),
                    "evidence": "HTTP only endpoint detected",
                    "impact": "Traffic transmitted in cleartext",
                    "remediation": "Enable HTTPS with valid TLS certificate"
                })
        return findings

    def _check_risky_services(self, services_data: list) -> list:
        findings = []
        dangerous = {
            23: ("Telnet", "critical", "Cleartext protocol, replace with SSH"),
            3389: ("RDP", "high", "Restrict RDP access using firewall rules"),
            5900: ("VNC", "high", "Restrict VNC access, use VPN"),
            2375: ("Docker API", "critical", "Unauthenticated Docker API is critical risk"),
            6379: ("Redis", "high", "Redis without auth allows data access"),
            27017: ("MongoDB", "high", "MongoDB without auth exposes database"),
            11211: ("Memcached", "medium", "Restrict Memcached to localhost"),
            9200: ("Elasticsearch", "high", "Elasticsearch without auth exposes all data"),
        }
        for svc in services_data:
            port = svc.get('port')
            if port in dangerous:
                name, severity, remediation = dangerous[port]
                findings.append({
                    "type": "exposed_service",
                    "category": f"Exposed {name}",
                    "severity": severity,
                    "asset": f"{svc.get('ip')}:{port}",
                    "evidence": f"{name} service publicly accessible",
                    "impact": f"Publicly exposed {name} service",
                    "remediation": remediation
                })
        return findings

    def _check_exposed_directories(self, directories: list) -> list:
        findings = []
        critical_paths = [
            (".git/config", "critical", "Source code exposure"),
            (".env", "critical", "Environment variables/secrets exposure"),
            ("phpinfo.php", "high", "PHP info disclosure"),
            ("actuator/env", "high", "Spring Boot environment variables exposure"),
            ("swagger", "medium", "API documentation exposed"),
            ("phpmyadmin", "high", "Database management interface exposed"),
            ("backup", "high", "Backup files accessible"),
            (".DS_Store", "low", "Directory structure disclosure"),
        ]
        for path in directories:
            for pattern, severity, impact in critical_paths:
                if pattern in path.lower():
                    findings.append({
                        "type": "information_disclosure",
                        "category": "Exposed Path",
                        "severity": severity,
                        "asset": path,
                        "evidence": f"Path {pattern} is accessible",
                        "impact": impact,
                        "remediation": "Restrict access to sensitive paths via server config"
                    })
                    break
        return findings

    def execute(self):
        self.logger.info("Aggregating findings from all phases...")

        headers_data = self._load_json_safe("headers.json")
        tls_data = self._load_json_safe("tls_report.json")
        services_data = self._load_json_safe("services.json")

        dirs_path = self.output_dir / "directories.txt"
        directories = []
        if dirs_path.exists():
            with open(dirs_path) as f:
                directories = [l.strip() for l in f if l.strip()]

        all_findings = []
        all_findings += self._check_cors(headers_data)
        all_findings += self._check_missing_headers(headers_data)
        all_findings += self._check_exposed_info(headers_data)
        all_findings += self._check_tls_issues(tls_data)
        all_findings += self._check_risky_services(services_data)
        all_findings += self._check_exposed_directories(directories)

        # Deduplicate
        seen = set()
        unique_findings = []
        for f in all_findings:
            key = (f['category'], f['asset'], f['evidence'])
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        self.write_output(self.output_file, unique_findings, mode="json")
        self.records_processed = len(unique_findings)

        severity_counts = Counter(f['severity'] for f in unique_findings)
        self.logger.info(
            f"Findings: {len(unique_findings)} total | "
            f"Critical: {severity_counts.get('critical', 0)} | "
            f"High: {severity_counts.get('high', 0)} | "
            f"Medium: {severity_counts.get('medium', 0)} | "
            f"Low: {severity_counts.get('low', 0)}"
        )
        return True
