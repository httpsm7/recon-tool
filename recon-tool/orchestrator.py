#!/usr/bin/env python3
"""
ReconOrchestrator - Main Entry Point
Modular automated security reconnaissance pipeline.

Usage:
  python orchestrator.py --full-scan --confirm
  python orchestrator.py --phase 5 --confirm
  python orchestrator.py --resume --confirm
  python orchestrator.py --list-phases
"""

import argparse
import json
import logging
import sys
import time
import yaml
from datetime import datetime
from pathlib import Path


# ============================================================
# Setup
# ============================================================

def load_config(config_path: str = "config.yaml") -> dict:
    try:
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        print(f"[ERROR] Config file not found: {config_path}")
        sys.exit(1)


def setup_logging(log_dir: str = "./logs"):
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format='[%(asctime)s] [%(levelname)s] %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S',
        handlers=[
            logging.FileHandler(f"{log_dir}/orchestrator.log"),
            logging.StreamHandler()
        ]
    )


# ============================================================
# State Manager
# ============================================================

class StateManager:
    def __init__(self, state_file: str = "./state.json"):
        self.state_file = Path(state_file)
        self.state = self._load()

    def _load(self) -> dict:
        if self.state_file.exists():
            with open(self.state_file) as f:
                return json.load(f)
        return {"completed_phases": [], "last_run": None, "scan_start": None}

    def save(self):
        with open(self.state_file, 'w') as f:
            json.dump(self.state, f, indent=2)

    def mark_completed(self, phase_number: int, status: dict):
        if phase_number not in self.state["completed_phases"]:
            self.state["completed_phases"].append(phase_number)
        self.state[f"phase_{phase_number}"] = status
        self.state["last_run"] = datetime.now().isoformat()
        self.save()

    def is_completed(self, phase_number: int) -> bool:
        return phase_number in self.state["completed_phases"]

    def reset(self):
        self.state = {"completed_phases": [], "last_run": None, "scan_start": None}
        self.save()


# ============================================================
# Phase Registry
# ============================================================

def build_phase_registry(config: dict, output_dir: str, log_dir: str) -> dict:
    """Lazily import and instantiate all phase modules."""
    from modules.phase1_scope import Phase1ScopeValidation
    from modules.phase2_subdomain_enum import Phase2SubdomainEnum
    from modules.phase3_dedup import Phase3Dedup
    from modules.phase4_dns import Phase4DNSAnalysis
    from modules.phase5_alive import Phase5AliveDetection
    from modules.phase6_ports import Phase6PortExposure
    from modules.phase7_services import Phase7ServiceFingerprint
    from modules.phase8_9_10 import Phase8OSFingerprint, Phase9HTTPHeaders, Phase10TLSConfig
    from modules.phase11_24 import (
        Phase11DirectoryExposure,
        Phase12ResponseAnalysis,
        Phase13to24SecurityFindings
    )
    from modules.phase25_risk_scoring import Phase25RiskScoring
    from modules.phase26_report import Phase26ReportGenerator

    args = (config, output_dir, log_dir)
    return {
        1:  ("Scope Validation",              Phase1ScopeValidation(*args)),
        2:  ("Subdomain Enumeration",         Phase2SubdomainEnum(*args)),
        3:  ("Asset Cleanup & Dedup",         Phase3Dedup(*args)),
        4:  ("DNS Analysis",                  Phase4DNSAnalysis(*args)),
        5:  ("Alive Host Detection",          Phase5AliveDetection(*args)),
        6:  ("Port Exposure",                 Phase6PortExposure(*args)),
        7:  ("Service Fingerprinting",        Phase7ServiceFingerprint(*args)),
        8:  ("OS Fingerprinting",             Phase8OSFingerprint(*args)),
        9:  ("HTTP Headers Analysis",         Phase9HTTPHeaders(*args)),
        10: ("TLS Configuration",             Phase10TLSConfig(*args)),
        11: ("Directory Exposure",            Phase11DirectoryExposure(*args)),
        12: ("Response Analysis",             Phase12ResponseAnalysis(*args)),
        13: ("Security Findings Aggregation", Phase13to24SecurityFindings(*args)),
        25: ("Risk Scoring",                  Phase25RiskScoring(*args)),
        26: ("Final Report Generation",       Phase26ReportGenerator(*args)),
    }


# ============================================================
# Orchestrator
# ============================================================

class Orchestrator:
    FULL_PIPELINE = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 25, 26]

    def __init__(self, config: dict, output_dir: str, log_dir: str):
        self.config = config
        self.output_dir = output_dir
        self.log_dir = log_dir
        self.logger = logging.getLogger("orchestrator")
        self.state = StateManager(config.get('paths', {}).get('state_file', './state.json'))
        self.phases = build_phase_registry(config, output_dir, log_dir)
        Path(output_dir).mkdir(parents=True, exist_ok=True)

    def _print_banner(self):
        banner = """
╔═══════════════════════════════════════════════════════╗
║         ReconOrchestrator v1.0                        ║
║         Modular Security Reconnaissance Pipeline      ║
║         For AUTHORIZED use only                       ║
╚═══════════════════════════════════════════════════════╝
"""
        print(banner)

    def _print_phase_summary(self, results: list):
        print("\n" + "="*60)
        print("EXECUTION SUMMARY")
        print("="*60)
        total_time = sum(float(r.get('execution_time', '0s').rstrip('s')) for r in results)
        for r in results:
            status_icon = "✅" if r['status'] == 'completed' else "❌"
            print(f"{status_icon} Phase {r['phase']:2d} | {r['phase_name']:<35} | "
                  f"{r['status']:<25} | {r['execution_time']:>8} | "
                  f"{r['records_processed']:>5} records")
        print(f"\nTotal execution time: {round(total_time, 1)}s")
        print("="*60)

    def run_phase(self, phase_number: int, force: bool = False) -> dict:
        if phase_number not in self.phases:
            self.logger.error(f"Phase {phase_number} not found in registry")
            return {"phase": phase_number, "status": "not_found"}

        name, module = self.phases[phase_number]

        if not force and self.state.is_completed(phase_number):
            self.logger.info(f"Phase {phase_number} already completed. Use --force to re-run.")
            return {"phase": phase_number, "phase_name": name, "status": "skipped",
                    "execution_time": "0s", "records_processed": 0}

        self.logger.info(f"\n{'─'*50}")
        self.logger.info(f"Running Phase {phase_number}: {name}")
        result = module.run()
        result['phase_name'] = name

        if result['status'] == 'completed':
            self.state.mark_completed(phase_number, result)

        return result

    def run_full_scan(self, resume: bool = False, force: bool = False) -> list:
        self._print_banner()
        results = []

        if not resume:
            self.state.reset()
            self.state.state['scan_start'] = datetime.now().isoformat()
            self.state.save()

        self.logger.info(f"Starting {'resumed' if resume else 'full'} scan pipeline...")

        for phase_num in self.FULL_PIPELINE:
            result = self.run_phase(phase_num, force=force)
            results.append(result)

            if result['status'].startswith('failed'):
                self.logger.error(f"Pipeline halted at Phase {phase_num}: {result['status']}")
                if result['status'] == 'failed_missing_input':
                    self.logger.warning("Missing input file. Continuing with remaining phases...")
                    continue

        self._print_phase_summary(results)
        self.logger.info("Scan complete. Report: output/final_report.html")
        return results


# ============================================================
# CLI Entry Point
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="ReconOrchestrator - Automated Security Reconnaissance Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python orchestrator.py --full-scan --confirm
  python orchestrator.py --phase 5 --confirm
  python orchestrator.py --resume --confirm
  python orchestrator.py --list-phases
        """
    )
    parser.add_argument('--full-scan', action='store_true', help='Run complete pipeline')
    parser.add_argument('--phase', type=int, help='Run a specific phase by number')
    parser.add_argument('--resume', action='store_true', help='Resume from last completed phase')
    parser.add_argument('--force', action='store_true', help='Force re-run even if completed')
    parser.add_argument('--confirm', action='store_true',
                        help='Required safety confirmation (authorized scope only)')
    parser.add_argument('--output-dir', default='./output', help='Output directory')
    parser.add_argument('--config', default='config.yaml', help='Config file path')
    parser.add_argument('--list-phases', action='store_true', help='List all phases')

    args = parser.parse_args()

    config = load_config(args.config)
    output_dir = args.output_dir
    log_dir = config.get('paths', {}).get('log_dir', './logs')

    setup_logging(log_dir)
    logger = logging.getLogger("main")

    # List phases
    if args.list_phases:
        phases = [
            (1,  "Scope Validation"),
            (2,  "Subdomain Enumeration"),
            (3,  "Asset Cleanup & Deduplication"),
            (4,  "DNS Analysis"),
            (5,  "Alive Host Detection"),
            (6,  "Port Exposure"),
            (7,  "Service Fingerprinting"),
            (8,  "OS Fingerprinting"),
            (9,  "HTTP Headers Analysis"),
            (10, "TLS Configuration"),
            (11, "Directory Exposure"),
            (12, "Response Analysis"),
            (13, "Security Findings Aggregation"),
            (25, "Risk Scoring"),
            (26, "Final Report Generation"),
        ]
        print("\n Available Phases:")
        print("─"*40)
        for num, name in phases:
            print(f"  Phase {num:2d}: {name}")
        print()
        return

    # Safety gate
    if config.get('safety', {}).get('require_confirmation', True):
        if not args.confirm:
            logger.error("SAFETY: --confirm flag required. Only run on authorized targets.")
            logger.error("Add --confirm to acknowledge you have explicit authorization.")
            sys.exit(1)

    logger.info("Authorization confirmed. Starting ReconOrchestrator...")

    orchestrator = Orchestrator(config, output_dir, log_dir)

    if args.phase:
        result = orchestrator.run_phase(args.phase, force=args.force)
        print(f"\nPhase {args.phase} result: {result['status']}")

    elif args.full_scan:
        orchestrator.run_full_scan(resume=False, force=args.force)

    elif args.resume:
        orchestrator.run_full_scan(resume=True, force=args.force)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
