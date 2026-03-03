"""
Phase 5 – Alive Host Detection
Input:  deduplicated_subdomains.txt
Output: alive_hosts.txt (format: https://host [status_code] [content_length])
"""

import urllib.request
import urllib.error
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from modules.base_module import BaseModule


class Phase5AliveDetection(BaseModule):

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 5
        self.phase_name = "Alive Host Detection"
        self.input_file = "deduplicated_subdomains.txt"
        self.output_file = "alive_hosts.txt"
        self.timeout = config.get('timeouts', {}).get('http_timeout', 10)
        self.threads = config.get('rate_limits', {}).get('concurrent_threads', 20)

    def _probe(self, subdomain: str) -> dict | None:
        """Probe a subdomain over HTTPS then HTTP."""
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        for scheme in ['https', 'http']:
            url = f"{scheme}://{subdomain}"
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0 ReconTool/1.0'})
                with urllib.request.urlopen(req, timeout=self.timeout, context=ssl_ctx if scheme == 'https' else None) as resp:
                    body = resp.read(1024)
                    return {
                        "url": url,
                        "host": subdomain,
                        "status_code": resp.status,
                        "content_length": len(body),
                        "scheme": scheme
                    }
            except urllib.error.HTTPError as e:
                # Even HTTP errors mean the host is alive
                return {
                    "url": url,
                    "host": subdomain,
                    "status_code": e.code,
                    "content_length": 0,
                    "scheme": scheme
                }
            except Exception:
                continue
        return None

    def execute(self):
        subdomains = self.read_input(self.input_file)
        self.logger.info(f"Probing {len(subdomains)} hosts with {self.threads} threads...")

        alive = []
        alive_lines = []

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe, sub): sub for sub in subdomains}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    alive.append(result)
                    line = f"{result['url']} [{result['status_code']}] [{result['content_length']}]"
                    alive_lines.append(line)
                    self.logger.debug(f"[ALIVE] {line}")

        # Sort by URL
        alive_lines.sort()

        # Write plain URL list for downstream phases
        plain_urls = [a['url'] for a in sorted(alive, key=lambda x: x['url'])]
        self.write_output(self.output_file, plain_urls)

        # Write detailed version
        self.write_output("alive_hosts_detailed.txt", alive_lines)

        self.records_processed = len(alive)
        self.logger.info(
            f"Alive: {len(alive)} / {len(subdomains)} | "
            f"({round(len(alive)/max(len(subdomains),1)*100, 1)}%)"
        )
        return True
