"""
Phase 26 – Final Report Generator
Input:  risk_scored.json + all output files
Output: final_report.html (+ optionally PDF)
"""

import json
from datetime import datetime
from pathlib import Path
from modules.base_module import BaseModule


class Phase26ReportGenerator(BaseModule):

    def __init__(self, config, output_dir="./output", log_dir="./logs"):
        super().__init__(config, output_dir, log_dir)
        self.phase_number = 26
        self.phase_name = "Final Report Generator"
        self.output_file = "final_report.html"

    def _load_json_safe(self, filename: str):
        path = self.output_dir / filename
        if not path.exists():
            return []
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return []

    def _load_text_safe(self, filename: str) -> list:
        path = self.output_dir / filename
        if not path.exists():
            return []
        with open(path) as f:
            return [l.strip() for l in f if l.strip()]

    def _severity_color(self, severity: str) -> str:
        colors = {
            "CRITICAL": "#dc2626",
            "HIGH": "#ea580c",
            "MEDIUM": "#d97706",
            "LOW": "#2563eb",
            "critical": "#dc2626",
            "high": "#ea580c",
            "medium": "#d97706",
            "low": "#2563eb",
            "info": "#6b7280"
        }
        return colors.get(severity, "#6b7280")

    def _severity_badge(self, severity: str) -> str:
        color = self._severity_color(severity)
        return f'<span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold;">{severity.upper()}</span>'

    def generate_html(self, scored_findings, alive_hosts, subdomains, services, tls_data) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        critical = [f for f in scored_findings if f.get('risk_level') == 'CRITICAL']
        high = [f for f in scored_findings if f.get('risk_level') == 'HIGH']
        medium = [f for f in scored_findings if f.get('risk_level') == 'MEDIUM']
        low = [f for f in scored_findings if f.get('risk_level') == 'LOW']

        findings_rows = ""
        for i, f in enumerate(scored_findings, 1):
            findings_rows += f"""
            <tr>
                <td>{i}</td>
                <td>{self._severity_badge(f.get('risk_level',''))}</td>
                <td>{f.get('cvss_score', 'N/A')}</td>
                <td>{f.get('category', '')}</td>
                <td style="max-width:300px;word-break:break-word;">{f.get('asset', '')}</td>
                <td style="max-width:300px;word-break:break-word;">{f.get('evidence', '')}</td>
                <td style="max-width:300px;word-break:break-word;">{f.get('remediation', '')}</td>
            </tr>"""

        services_rows = ""
        for svc in services[:50]:
            risk_color = self._severity_color(svc.get('risk_flag', 'LOW').lower())
            services_rows += f"""
            <tr>
                <td>{svc.get('ip','')}</td>
                <td>{svc.get('port','')}</td>
                <td>{svc.get('service','')}</td>
                <td>{svc.get('version','')}</td>
                <td><span style="color:{risk_color};font-weight:bold;">{svc.get('risk_flag','')}</span></td>
            </tr>"""

        tls_rows = ""
        for t in tls_data[:30]:
            issues = ', '.join(t.get('issues', [])) or 'None'
            tls_rows += f"""
            <tr>
                <td style="max-width:250px;word-break:break-word;">{t.get('url','')}</td>
                <td>{t.get('protocol','N/A')}</td>
                <td>{t.get('issuer','N/A')}</td>
                <td>{t.get('days_remaining','N/A')}</td>
                <td style="color:{'#dc2626' if t.get('issues') else '#16a34a'}">{issues}</td>
            </tr>"""

        hosts_list = ''.join(f'<li><code>{h}</code></li>' for h in alive_hosts[:50])
        subdomain_count = len(subdomains)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Reconnaissance Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f1f5f9; color: #1e293b; }}
  .container {{ max-width: 1200px; margin: 0 auto; padding: 30px 20px; }}
  .header {{ background: linear-gradient(135deg, #1e293b, #0f172a); color: white; padding: 40px; border-radius: 12px; margin-bottom: 30px; }}
  .header h1 {{ font-size: 28px; margin-bottom: 8px; }}
  .header p {{ opacity: 0.7; font-size: 14px; }}
  .stat-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 30px; }}
  .stat-card {{ background: white; border-radius: 10px; padding: 20px; text-align: center; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }}
  .stat-card .number {{ font-size: 36px; font-weight: bold; }}
  .stat-card .label {{ font-size: 13px; color: #64748b; margin-top: 4px; }}
  .section {{ background: white; border-radius: 10px; padding: 24px; margin-bottom: 24px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }}
  .section h2 {{ font-size: 18px; margin-bottom: 16px; padding-bottom: 10px; border-bottom: 2px solid #e2e8f0; color: #0f172a; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ background: #f8fafc; text-align: left; padding: 10px 12px; font-weight: 600; color: #475569; border-bottom: 2px solid #e2e8f0; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  tr:hover td {{ background: #f8fafc; }}
  .exec-summary {{ background: #f0f9ff; border-left: 4px solid #0ea5e9; padding: 16px 20px; border-radius: 0 8px 8px 0; margin-bottom: 20px; line-height: 1.6; }}
  .alert {{ padding: 12px 16px; border-radius: 8px; margin-bottom: 12px; }}
  .alert-critical {{ background: #fef2f2; border: 1px solid #fecaca; }}
  .alert-high {{ background: #fff7ed; border: 1px solid #fed7aa; }}
  ul {{ padding-left: 20px; }}
  li {{ margin-bottom: 4px; font-size: 13px; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 3px; font-size: 12px; }}
  .footer {{ text-align: center; color: #94a3b8; font-size: 12px; margin-top: 30px; padding: 20px; }}
  @media print {{
    body {{ background: white; }}
    .container {{ max-width: 100%; padding: 20px; }}
  }}
</style>
</head>
<body>
<div class="container">

  <!-- HEADER -->
  <div class="header">
    <h1>🔍 Security Reconnaissance Report</h1>
    <p>Generated: {now} &nbsp;|&nbsp; Tool: ReconOrchestrator v1.0</p>
    <p style="margin-top:8px;opacity:0.5;">CONFIDENTIAL - Authorized Security Assessment Only</p>
  </div>

  <!-- STATS -->
  <div class="stat-grid">
    <div class="stat-card">
      <div class="number" style="color:#dc2626">{len(critical)}</div>
      <div class="label">Critical Findings</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#ea580c">{len(high)}</div>
      <div class="label">High Findings</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#d97706">{len(medium)}</div>
      <div class="label">Medium Findings</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#2563eb">{subdomain_count}</div>
      <div class="label">Assets Discovered</div>
    </div>
  </div>

  <!-- EXECUTIVE SUMMARY -->
  <div class="section">
    <h2>📋 Executive Summary</h2>
    <div class="exec-summary">
      This report presents the findings of an automated security reconnaissance assessment.
      A total of <strong>{subdomain_count} assets</strong> were identified, of which
      <strong>{len(alive_hosts)} hosts</strong> were confirmed active.
      The assessment identified <strong>{len(scored_findings)} security findings</strong>,
      including <strong>{len(critical)} critical</strong> and <strong>{len(high)} high severity</strong> issues
      requiring immediate attention.
    </div>
    {'<div class="alert alert-critical"><strong>⚠️ Critical Issues Require Immediate Action</strong><br>Remediate critical findings within 24-48 hours.</div>' if critical else ''}
    {'<div class="alert alert-high"><strong>⚠️ High Severity Issues Detected</strong><br>Remediate high findings within 7 days.</div>' if high else ''}
  </div>

  <!-- ASSET SUMMARY -->
  <div class="section">
    <h2>🌐 Asset Summary</h2>
    <div class="stat-grid" style="grid-template-columns: repeat(3, 1fr);">
      <div class="stat-card">
        <div class="number" style="color:#0ea5e9">{subdomain_count}</div>
        <div class="label">Total Subdomains</div>
      </div>
      <div class="stat-card">
        <div class="number" style="color:#16a34a">{len(alive_hosts)}</div>
        <div class="label">Alive Hosts</div>
      </div>
      <div class="stat-card">
        <div class="number" style="color:#7c3aed">{len(services)}</div>
        <div class="label">Open Services</div>
      </div>
    </div>
    <h3 style="margin:16px 0 8px;font-size:14px;color:#475569;">Alive Hosts (first 50)</h3>
    <ul>{hosts_list}</ul>
  </div>

  <!-- ALL FINDINGS -->
  <div class="section">
    <h2>🔴 Findings by Risk Level</h2>
    <div style="overflow-x:auto;">
    <table>
      <thead>
        <tr>
          <th>#</th>
          <th>Risk</th>
          <th>Score</th>
          <th>Category</th>
          <th>Asset</th>
          <th>Evidence</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        {findings_rows if findings_rows else '<tr><td colspan="7" style="text-align:center;color:#94a3b8;padding:30px;">No findings recorded</td></tr>'}
      </tbody>
    </table>
    </div>
  </div>

  <!-- SERVICES -->
  <div class="section">
    <h2>🔌 Exposed Services</h2>
    <div style="overflow-x:auto;">
    <table>
      <thead>
        <tr><th>IP</th><th>Port</th><th>Service</th><th>Version</th><th>Risk</th></tr>
      </thead>
      <tbody>
        {services_rows if services_rows else '<tr><td colspan="5" style="text-align:center;color:#94a3b8;padding:30px;">No services recorded</td></tr>'}
      </tbody>
    </table>
    </div>
  </div>

  <!-- TLS -->
  <div class="section">
    <h2>🔒 TLS Configuration</h2>
    <div style="overflow-x:auto;">
    <table>
      <thead>
        <tr><th>URL</th><th>Protocol</th><th>Issuer</th><th>Days Remaining</th><th>Issues</th></tr>
      </thead>
      <tbody>
        {tls_rows if tls_rows else '<tr><td colspan="5" style="text-align:center;color:#94a3b8;padding:30px;">No TLS data recorded</td></tr>'}
      </tbody>
    </table>
    </div>
  </div>

  <!-- REMEDIATION GUIDE -->
  <div class="section">
    <h2>🛠 Remediation Priority Guide</h2>
    <table>
      <thead><tr><th>Priority</th><th>Timeframe</th><th>Action</th></tr></thead>
      <tbody>
        <tr><td>{self._severity_badge('CRITICAL')}</td><td>24–48 hours</td><td>Immediately restrict exposed services, rotate credentials, patch critical vulnerabilities</td></tr>
        <tr><td>{self._severity_badge('HIGH')}</td><td>7 days</td><td>Address TLS issues, restrict dangerous ports, fix auth misconfigurations</td></tr>
        <tr><td>{self._severity_badge('MEDIUM')}</td><td>30 days</td><td>Fix CORS policies, add missing security headers, restrict directory access</td></tr>
        <tr><td>{self._severity_badge('LOW')}</td><td>90 days</td><td>Remove information disclosure, clean up server banners</td></tr>
      </tbody>
    </table>
  </div>

  <div class="footer">
    ReconOrchestrator v1.0 &nbsp;|&nbsp; Generated {now} &nbsp;|&nbsp;
    CONFIDENTIAL – For authorized use only
  </div>

</div>
</body>
</html>"""
        return html

    def execute(self):
        self.logger.info("Generating final security report...")

        scored_findings = self._load_json_safe("risk_scored.json")
        alive_hosts = self._load_text_safe("alive_hosts.txt")
        subdomains = self._load_text_safe("deduplicated_subdomains.txt")
        services = self._load_json_safe("services.json")
        tls_data = self._load_json_safe("tls_report.json")

        html = self.generate_html(scored_findings, alive_hosts, subdomains, services, tls_data)

        report_path = self.output_dir / self.output_file
        with open(report_path, 'w') as f:
            f.write(html)

        self.records_processed = len(scored_findings)
        self.logger.info(f"Report generated: {report_path}")
        return True
