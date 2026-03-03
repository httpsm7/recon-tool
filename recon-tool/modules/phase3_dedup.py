"""
Phase 3 – Asset Cleanup & Deduplication
Input:  subdomains.txt
Output: deduplicated_subdomains.txt
"""

import re
from modules.base_module import BaseModule


class Phase3Dedup(BaseModule):

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 3
        self.phase_name = "Asset Cleanup & Deduplication"
        self.input_file = "subdomains.txt"
        self.output_file = "deduplicated_subdomains.txt"

    def _normalize(self, entry: str) -> str:
        """Lowercase, strip protocols and trailing dots/slashes."""
        entry = entry.lower().strip()
        entry = re.sub(r'^https?://', '', entry)
        entry = re.sub(r'^www\.', '', entry) if entry.count('.') > 1 else entry
        entry = entry.rstrip('/')
        entry = entry.rstrip('.')
        return entry

    def _is_wildcard_noise(self, entry: str) -> bool:
        """Filter out wildcard-style junk entries."""
        noise_patterns = ['*', '<', '>', '%', '?', '#', ' ']
        return any(c in entry for c in noise_patterns)

    def execute(self):
        raw = self.read_input(self.input_file)
        self.logger.info(f"Input: {len(raw)} raw subdomains")

        seen = set()
        cleaned = []
        removed_wildcards = 0
        removed_dups = 0

        for entry in raw:
            normalized = self._normalize(entry)

            if not normalized:
                continue

            if self._is_wildcard_noise(normalized):
                removed_wildcards += 1
                self.logger.debug(f"[NOISE REMOVED] {normalized}")
                continue

            if normalized in seen:
                removed_dups += 1
                continue

            seen.add(normalized)
            cleaned.append(normalized)

        cleaned.sort()
        self.write_output(self.output_file, cleaned)
        self.records_processed = len(cleaned)

        self.logger.info(
            f"Cleanup complete | "
            f"Input: {len(raw)} | "
            f"Wildcards removed: {removed_wildcards} | "
            f"Duplicates removed: {removed_dups} | "
            f"Output: {len(cleaned)}"
        )
        return True
