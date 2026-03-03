"""
Phase 1 – Scope Validation
Input:  scope.txt
Output: validated_scope.txt
"""

import re
from modules.base_module import BaseModule


class Phase1ScopeValidation(BaseModule):

    DOMAIN_REGEX = re.compile(
        r'^(?:[a-zA-Z0-9]'
        r'(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
        r'+[a-zA-Z]{2,}$'
    )
    IP_REGEX = re.compile(
        r'^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$'
    )
    WILDCARD_REGEX = re.compile(r'^\*\.')

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 1
        self.phase_name = "Scope Validation"
        self.input_file = "scope.txt"
        self.output_file = "validated_scope.txt"

    def _is_valid_entry(self, entry: str) -> bool:
        """Validate domain, IP, CIDR, or wildcard domain."""
        if self.WILDCARD_REGEX.match(entry):
            # Validate the base domain
            base = entry[2:]
            return bool(self.DOMAIN_REGEX.match(base))
        return bool(self.DOMAIN_REGEX.match(entry) or self.IP_REGEX.match(entry))

    def execute(self):
        raw_entries = self.read_input(self.input_file)
        self.logger.info(f"Loaded {len(raw_entries)} entries from scope.txt")

        valid = []
        invalid = []

        for entry in raw_entries:
            entry = entry.strip().lower()
            if self._is_valid_entry(entry):
                valid.append(entry)
                self.logger.debug(f"[VALID]   {entry}")
            else:
                invalid.append(entry)
                self.logger.warning(f"[INVALID] {entry}")

        if invalid:
            self.logger.warning(f"{len(invalid)} entries failed validation: {invalid}")

        # Deduplicate
        valid = list(dict.fromkeys(valid))

        self.write_output(self.output_file, valid)
        self.records_processed = len(valid)

        self.logger.info(f"Validated {len(valid)} entries | Rejected {len(invalid)}")
        return True
