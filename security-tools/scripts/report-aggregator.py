#!/usr/bin/env python3
"""
Security Report Aggregator
Generates comprehensive security reports from all scan results
Supports HTML, JSON, and Markdown formats
"""

import argparse
import json
import os
from pathlib import Path
from typing import Dict, List
from datetime import datetime
from collections import defaultdict


class ReportAggregator:
    def __init__(self, scan_dir: str):
        self.scan_dir = Path(scan_dir)
        self.data = {}

    def load_all_data(self):
        """Load all scan data from policy results"""
        policy_file = self.scan_dir / 'policy-results.json'
        if policy_file.exists():
            with open(policy_file, 'r') as f:
                self.data = json.load(f)
        else:
            print(f"⚠️  No policy results found at {policy_file}")
            self.data = self._get_empty_data()

    def _get_empty_data(self) -> Dict:
        """Return empty data structure"""
        return {
            'timestamp': datetime.utcnow().isoformat(),
            'passed': True,
            'summary': {
                'secrets': 0,
                'dependencies': 0,
                'sast': 0,
                'container': 0,
                'iac': 0
            },
            'severity_breakdown': {
                'dependencies': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
                'sast': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
                'container': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
                'iac': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
            },
            'violations': [],
            'findings': {
                'secrets': [],
                'dependencies': [],
                'sast': [],
                'container': [],
                'iac': []
            }
        }

    def generate_html_report(self, output_file: str):
        """Generate comprehensive HTML security report"""
        html = self._generate_html()
        with open(output_file, 'w') as f:
            f.write(html)
        print(f"✅ HTML report generated: {output_file}")

    def generate_json_report(self, output_file: str):
        """Generate JSON report"""
        with open(output_file, 'w') as f:
            json.dump(self.data, f, indent=2)
        print(f"✅ JSON report generated: {output_file}")

    def generate_markdown_report(self, output_file: str):
        """Generate Markdown report"""
        md = self._generate_markdown()
        with open(output_file, 'w') as f:
            f.write(md)
        print(f"✅ Markdown report generated: {output_file}")

    def _generate_html(self) -> str:
        """Generate HTML report content"""
        status = "PASSED" if self.data.get('passed') else "FAILED"
        status_color = "#28a745" if self.data.get('passed') else "#dc3545"
        summary = self.data.get('summary', {})
        severity_breakdown = self.data.get('severity_breakdown', {})
        violations = self.data.get('violations', [])

        total_issues = sum(summary.values())

        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DevSecOps Security Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: #f5f7fa;
            color: #2d3748;
            line-height: 1.6;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            padding: 20px;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px 20px;
            border-radius: 12px;
            margin-bottom: 30px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
        }}
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        .header .timestamp {{
            opacity: 0.9;
            font-size: 0.95em;
        }}
        .status-badge {{
            display: inline-block;
            background: {status_color};
            color: white;
            padding: 10px 25px;
            border-radius: 25px;
            font-weight: bold;
            font-size: 1.1em;
            margin-top: 20px;
        }}
        .dashboard {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .card {{
            background: white;
            padding: 25px;
            border-radius: 12px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.08);
            transition: transform 0.2s;
        }}
        .card:hover {{
            transform: translateY(-5px);
            box-shadow: 0 8px 25px rgba(0,0,0,0.12);
        }}
        .card-title {{
            font-size: 0.9em;
            color: #718096;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 10px;
        }}
        .card-value {{
            font-size: 2.5em;
            font-weight: bold;
            color: #2d3748;
        }}
        .card-icon {{
            font-size: 2em;
            margin-bottom: 10px;
        }}
        .severity-breakdown {{
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.08);
            margin-bottom: 30px;
        }}
        .severity-breakdown h2 {{
            margin-bottom: 25px;
            color: #2d3748;
        }}
        .severity-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }}
        .severity-item {{
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid;
        }}
        .severity-critical {{
            background: #fff5f5;
            border-color: #c53030;
        }}
        .severity-high {{
            background: #fffaf0;
            border-color: #dd6b20;
        }}
        .severity-medium {{
            background: #fffaf0;
            border-color: #ed8936;
        }}
        .severity-low {{
            background: #f0fff4;
            border-color: #38a169;
        }}
        .severity-label {{
            font-size: 0.85em;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .severity-count {{
            font-size: 1.8em;
            font-weight: bold;
            margin-top: 5px;
        }}
        .violations {{
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.08);
            margin-bottom: 30px;
        }}
        .violation-item {{
            padding: 20px;
            margin: 15px 0;
            border-left: 4px solid #dc3545;
            background: #fff5f5;
            border-radius: 8px;
        }}
        .violation-severity {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: bold;
            margin-right: 10px;
        }}
        .findings {{
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.08);
        }}
        .findings-section {{
            margin-bottom: 30px;
        }}
        .findings-section h3 {{
            color: #2d3748;
            margin-bottom: 15px;
            padding-bottom: 10px;
            border-bottom: 2px solid #e2e8f0;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th {{
            background: #f7fafc;
            padding: 12px;
            text-align: left;
            font-weight: 600;
            color: #4a5568;
            border-bottom: 2px solid #e2e8f0;
        }}
        td {{
            padding: 12px;
            border-bottom: 1px solid #e2e8f0;
        }}
        tr:hover {{
            background: #f7fafc;
        }}
        .badge {{
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 0.8em;
            font-weight: 600;
        }}
        .badge-critical {{
            background: #feb2b2;
            color: #742a2a;
        }}
        .badge-high {{
            background: #fbd38d;
            color: #7c2d12;
        }}
        .badge-medium {{
            background: #feebc8;
            color: #7c2d12;
        }}
        .badge-low {{
            background: #9ae6b4;
            color: #22543d;
        }}
        .footer {{
            text-align: center;
            margin-top: 50px;
            padding: 30px;
            color: #718096;
            border-top: 1px solid #e2e8f0;
        }}
        @media print {{
            .card:hover {{
                transform: none;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ DevSecOps Security Report</h1>
            <p class="timestamp">Generated: {self.data.get('timestamp', 'N/A')}</p>
            <div class="status-badge">{status}</div>
        </div>

        <div class="dashboard">
            <div class="card">
                <div class="card-icon">🔐</div>
                <div class="card-title">Secrets Found</div>
                <div class="card-value">{summary.get('secrets', 0)}</div>
            </div>
            <div class="card">
                <div class="card-icon">📦</div>
                <div class="card-title">Dependency Issues</div>
                <div class="card-value">{summary.get('dependencies', 0)}</div>
            </div>
            <div class="card">
                <div class="card-icon">🔍</div>
                <div class="card-title">SAST Findings</div>
                <div class="card-value">{summary.get('sast', 0)}</div>
            </div>
            <div class="card">
                <div class="card-icon">🐳</div>
                <div class="card-title">Container Vulnerabilities</div>
                <div class="card-value">{summary.get('container', 0)}</div>
            </div>
            <div class="card">
                <div class="card-icon">⚙️</div>
                <div class="card-title">IaC Issues</div>
                <div class="card-value">{summary.get('iac', 0)}</div>
            </div>
            <div class="card">
                <div class="card-icon">🎯</div>
                <div class="card-title">Total Issues</div>
                <div class="card-value">{total_issues}</div>
            </div>
        </div>

        <div class="severity-breakdown">
            <h2>📊 Severity Breakdown</h2>
            {self._generate_severity_html(severity_breakdown)}
        </div>

        {self._generate_violations_html(violations)}

        {self._generate_findings_html(self.data.get('findings', {}))}

        <div class="footer">
            <p>Generated by DevSecOps Pipeline • {datetime.utcnow().year}</p>
            <p>🛡️ Security is everyone's responsibility</p>
        </div>
    </div>
</body>
</html>
"""
        return html

    def _generate_severity_html(self, severity_breakdown: Dict) -> str:
        """Generate severity breakdown HTML"""
        html = ""
        for category, severities in severity_breakdown.items():
            html += f"<h3>{category.upper()}</h3>"
            html += '<div class="severity-grid">'
            for severity, count in severities.items():
                css_class = f"severity-{severity.lower()}"
                html += f'''
                <div class="severity-item {css_class}">
                    <div class="severity-label">{severity}</div>
                    <div class="severity-count">{count}</div>
                </div>
                '''
            html += '</div>'
        return html

    def _generate_violations_html(self, violations: List) -> str:
        """Generate violations HTML"""
        if not violations:
            return ""

        html = '<div class="violations"><h2>❌ Policy Violations</h2>'
        for violation in violations:
            severity = violation.get('severity', 'MEDIUM')
            html += f'''
            <div class="violation-item">
                <span class="violation-severity badge-{severity.lower()}">{severity}</span>
                <strong>{violation.get('policy', 'Unknown')}</strong>: {violation.get('message', '')}
            </div>
            '''
        html += '</div>'
        return html

    def _generate_findings_html(self, findings: Dict) -> str:
        """Generate findings tables HTML"""
        html = '<div class="findings"><h2>🔎 Detailed Findings</h2>'

        # Secrets
        if findings.get('secrets'):
            html += self._generate_findings_table('Secrets', findings['secrets'], [
                ('Tool', 'tool'),
                ('Type', 'type'),
                ('File', 'file'),
                ('Severity', 'severity')
            ])

        # Dependencies
        if findings.get('dependencies'):
            html += self._generate_findings_table('Dependencies', findings['dependencies'], [
                ('Tool', 'tool'),
                ('Package', 'package'),
                ('Severity', 'severity'),
                ('Vulnerability', 'vulnerability')
            ])

        # SAST
        if findings.get('sast'):
            html += self._generate_findings_table('SAST', findings['sast'], [
                ('Tool', 'tool'),
                ('Rule', 'rule'),
                ('File', 'file'),
                ('Severity', 'severity'),
                ('Message', 'message')
            ])

        # Container
        if findings.get('container'):
            html += self._generate_findings_table('Container', findings['container'], [
                ('Tool', 'tool'),
                ('Package', 'package'),
                ('Vulnerability', 'vulnerability'),
                ('Severity', 'severity'),
                ('Fixed Version', 'fixed_version')
            ])

        # IaC
        if findings.get('iac'):
            html += self._generate_findings_table('Infrastructure as Code', findings['iac'], [
                ('Tool', 'tool'),
                ('Check', 'check'),
                ('File', 'file'),
                ('Severity', 'severity'),
                ('Message', 'message')
            ])

        html += '</div>'
        return html

    def _generate_findings_table(self, title: str, findings: List, columns: List) -> str:
        """Generate HTML table for findings"""
        html = f'<div class="findings-section"><h3>{title} ({len(findings)} findings)</h3>'
        html += '<table><thead><tr>'

        for col_name, _ in columns:
            html += f'<th>{col_name}</th>'
        html += '</tr></thead><tbody>'

        for finding in findings[:100]:  # Limit to 100 for performance
            html += '<tr>'
            for _, col_key in columns:
                value = finding.get(col_key, 'N/A')
                if col_key == 'severity':
                    html += f'<td><span class="badge badge-{value.lower()}">{value}</span></td>'
                else:
                    html += f'<td>{value}</td>'
            html += '</tr>'

        if len(findings) > 100:
            html += f'<tr><td colspan="{len(columns)}"><em>... and {len(findings) - 100} more</em></td></tr>'

        html += '</tbody></table></div>'
        return html

    def _generate_markdown(self) -> str:
        """Generate Markdown report"""
        status = "✅ PASSED" if self.data.get('passed') else "❌ FAILED"
        summary = self.data.get('summary', {})

        md = f"""# DevSecOps Security Report

**Status:** {status}
**Generated:** {self.data.get('timestamp', 'N/A')}

---

## Summary

| Category | Count |
|----------|-------|
| 🔐 Secrets | {summary.get('secrets', 0)} |
| 📦 Dependencies | {summary.get('dependencies', 0)} |
| 🔍 SAST | {summary.get('sast', 0)} |
| 🐳 Container | {summary.get('container', 0)} |
| ⚙️ IaC | {summary.get('iac', 0)} |

---

## Severity Breakdown

"""
        severity_breakdown = self.data.get('severity_breakdown', {})
        for category, severities in severity_breakdown.items():
            md += f"\n### {category.upper()}\n\n"
            md += "| Severity | Count |\n|----------|-------|\n"
            for severity, count in severities.items():
                md += f"| {severity} | {count} |\n"

        violations = self.data.get('violations', [])
        if violations:
            md += "\n---\n\n## Policy Violations\n\n"
            for i, violation in enumerate(violations, 1):
                md += f"{i}. **[{violation.get('severity')}]** {violation.get('policy')}: {violation.get('message')}\n"

        md += "\n---\n\n*Generated by DevSecOps Pipeline*\n"
        return md


def main():
    parser = argparse.ArgumentParser(description='Generate security reports')
    parser.add_argument('--scan-dir', required=True, help='Directory containing scan results')
    parser.add_argument('--output', required=True, help='Output file path')
    parser.add_argument('--format', choices=['html', 'json', 'markdown'], default='html',
                        help='Output format')

    args = parser.parse_args()

    aggregator = ReportAggregator(args.scan_dir)
    aggregator.load_all_data()

    if args.format == 'html':
        aggregator.generate_html_report(args.output)
    elif args.format == 'json':
        aggregator.generate_json_report(args.output)
    elif args.format == 'markdown':
        aggregator.generate_markdown_report(args.output)


if __name__ == '__main__':
    main()
