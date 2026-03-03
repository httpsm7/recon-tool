# ReconOrchestrator v1.0
## Modular Automated Security Reconnaissance Pipeline

> ⚠️ **FOR AUTHORIZED USE ONLY** — Run only on targets you have explicit written permission to test.

---

## 📁 Project Structure

```
recon-tool/
├── input/
│   └── scope.txt              ← Add your authorized targets here
├── output/                    ← All results written here
├── logs/                      ← Execution logs
├── modules/
│   ├── base_module.py         ← Abstract base class
│   ├── phase1_scope.py        ← Phase 1: Scope Validation
│   ├── phase2_subdomain_enum.py ← Phase 2: Subdomain Enumeration
│   ├── phase3_dedup.py        ← Phase 3: Asset Cleanup
│   ├── phase4_dns.py          ← Phase 4: DNS Analysis
│   ├── phase5_alive.py        ← Phase 5: Alive Detection
│   ├── phase6_ports.py        ← Phase 6: Port Exposure
│   ├── phase7_services.py     ← Phase 7: Service Fingerprinting
│   ├── phase8_9_10.py         ← Phase 8/9/10: OS, Headers, TLS
│   ├── phase11_24.py          ← Phase 11-13: Dirs, Response, Findings
│   ├── phase25_risk_scoring.py ← Phase 25: Risk Scoring
│   └── phase26_report.py      ← Phase 26: Final Report (HTML)
├── orchestrator.py            ← Main CLI entry point
├── config.yaml                ← Configuration file
└── requirements.txt
```

---

## 🚀 Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Add Targets
Edit `input/scope.txt`:
```
example.com
*.example.com
```

### 3. Run Full Scan
```bash
python orchestrator.py --full-scan --confirm
```

---

## 🛠 CLI Options

| Flag | Description |
|------|-------------|
| `--full-scan` | Run complete pipeline from start |
| `--phase N` | Run only phase N |
| `--resume` | Resume from last completed phase |
| `--force` | Re-run even if phase already completed |
| `--confirm` | Required safety flag (explicit authorization) |
| `--output-dir PATH` | Custom output directory |
| `--config FILE` | Custom config file |
| `--list-phases` | List all available phases |

### Examples
```bash
# Full scan
python orchestrator.py --full-scan --confirm

# Run only alive detection
python orchestrator.py --phase 5 --confirm

# Resume interrupted scan
python orchestrator.py --resume --confirm

# Re-run a phase forcefully
python orchestrator.py --phase 9 --force --confirm

# Custom output directory
python orchestrator.py --full-scan --output-dir /tmp/results --confirm
```

---

## 📊 Pipeline Phases

| Phase | Name | Input | Output |
|-------|------|-------|--------|
| 1 | Scope Validation | scope.txt | validated_scope.txt |
| 2 | Subdomain Enumeration | validated_scope.txt | subdomains.txt |
| 3 | Asset Cleanup | subdomains.txt | deduplicated_subdomains.txt |
| 4 | DNS Analysis | deduplicated_subdomains.txt | resolved_ips.txt |
| 5 | Alive Detection | deduplicated_subdomains.txt | alive_hosts.txt |
| 6 | Port Exposure | resolved_ips.txt | open_ports.txt |
| 7 | Service Fingerprinting | open_ports.txt | services.json |
| 8 | OS Fingerprinting | services.json | os_detection.json |
| 9 | HTTP Headers | alive_hosts.txt | headers.json |
| 10 | TLS Config | alive_hosts.txt | tls_report.json |
| 11 | Directory Exposure | alive_hosts.txt | directories.txt |
| 12 | Response Analysis | alive_hosts.txt | response_patterns.json |
| 13 | Security Findings | (all) | findings.json |
| 25 | Risk Scoring | findings.json | risk_scored.json |
| 26 | Final Report | (all) | final_report.html |

---

## 📄 Output: Final Report

Open `output/final_report.html` in any browser for:
- Executive Summary
- Risk statistics (Critical/High/Medium/Low)
- All findings with CVSS-like scores
- Exposed services table
- TLS configuration table
- Remediation priority guide

---

## ⚙️ Configuration (config.yaml)

Key settings:
```yaml
tools:
  use_subfinder: true    # Enable if subfinder is installed
  use_amass: false

timeouts:
  http_timeout: 10
  dns_timeout: 5

rate_limits:
  concurrent_threads: 20

safety:
  require_confirmation: true   # Always keep this true
```

---

## 🔒 Legal & Ethical Usage

This tool is for **authorized security testing only**. Before running:
1. Obtain written authorization from the target organization
2. Define the scope clearly in `scope.txt`
3. Never run against systems you don't own or have permission to test
4. Store results securely and handle data responsibly
