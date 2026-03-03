"""
Phase 25 – Risk Scoring Engine (CVSS-Like)
Input:  findings.json
Output: risk_scored.json
"""

import json
from modules.base_module import BaseModule


class Phase25RiskScoring(BaseModule):

    # Base scores by severity
    SEVERITY_BASE_SCORES = {
        "critical": 9.5,
        "high": 7.5,
        "medium": 5.0,
        "low": 2.5,
        "info": 0.5
    }

    # Category multipliers
    CATEGORY_MULTIPLIERS = {
        "Exposed Docker API": 1.2,
        "Exposed Telnet": 1.1,
        "Exposed Redis": 1.1,
        "Exposed Elasticsearch": 1.1,
        "No TLS": 1.1,
        "CORS": 0.9,
        "Missing Security Header": 0.8,
        "Server Info Exposure": 0.7,
        "TLS Configuration": 1.0,
        "Exposed Path": 1.0,
    }

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 25
        self.phase_name = "Risk Scoring Engine"
        self.input_file = "findings.json"
        self.output_file = "risk_scored.json"
        self.scoring_config = config.get('risk_scoring', {})

    def _calculate_cvss_like(self, finding: dict) -> dict:
        """Generate CVSS-like score."""
        severity = finding.get('severity', 'low')
        category = finding.get('category', '')

        base = self.SEVERITY_BASE_SCORES.get(severity, 2.5)
        multiplier = self.CATEGORY_MULTIPLIERS.get(category, 1.0)

        # Adjustments
        # Public exploit factor
        exploit_factor = 1.0
        high_exploit = ["Exposed Docker API", "Exposed Redis", "Exposed MongoDB",
                        "Exposed Elasticsearch", "Exposed Telnet"]
        if any(h in category for h in high_exploit):
            exploit_factor = 1.15

        # Authentication required? (exposed services = no auth assumed)
        auth_factor = 1.0
        if finding.get('type') == 'exposed_service':
            auth_factor = 1.1

        raw_score = base * multiplier * exploit_factor * auth_factor
        final_score = min(round(raw_score, 1), 10.0)

        if final_score >= self.scoring_config.get('critical_threshold', 9.0):
            risk_level = "CRITICAL"
        elif final_score >= self.scoring_config.get('high_threshold', 7.0):
            risk_level = "HIGH"
        elif final_score >= self.scoring_config.get('medium_threshold', 4.0):
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "cvss_score": final_score,
            "risk_level": risk_level,
            "score_breakdown": {
                "base": base,
                "category_multiplier": multiplier,
                "exploit_factor": exploit_factor,
                "auth_factor": auth_factor
            }
        }

    def execute(self):
        path = self.output_dir / self.input_file
        if not path.exists():
            self.logger.warning("findings.json not found, skipping risk scoring")
            return True

        with open(path, 'r') as f:
            findings = json.load(f)

        self.logger.info(f"Scoring {len(findings)} findings...")

        scored = []
        for finding in findings:
            score_data = self._calculate_cvss_like(finding)
            scored_finding = {**finding, **score_data}
            scored.append(scored_finding)

        # Sort by score descending
        scored.sort(key=lambda x: x.get('cvss_score', 0), reverse=True)

        self.write_output(self.output_file, scored, mode="json")
        self.records_processed = len(scored)

        critical = sum(1 for f in scored if f['risk_level'] == 'CRITICAL')
        high = sum(1 for f in scored if f['risk_level'] == 'HIGH')
        medium = sum(1 for f in scored if f['risk_level'] == 'MEDIUM')
        low = sum(1 for f in scored if f['risk_level'] == 'LOW')

        self.logger.info(
            f"Risk scoring complete: "
            f"CRITICAL={critical} | HIGH={high} | MEDIUM={medium} | LOW={low}"
        )
        return True
