#!/usr/bin/env python3
"""
Security Policy Enforcement Script
Aggregates security scan results and enforces policies defined in security-policy.yml
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime
import yaml


class PolicyEnforcer:
    def __init__(self, scan_dir: str, policy_config: str):
        self.scan_dir = Path(scan_dir)
        self.policy_config = self._load_policy(policy_config)
        self.violations = []
        self.findings = {
            'secrets': [],
            'dependencies': [],
            'sast': [],
            'container': [],
            'iac': [],
            'dast': []
        }

    def _load_policy(self, policy_path: str) -> Dict:
        """Load security policy configuration"""
        try:
            with open(policy_path, 'r') as f:
                return yaml.safe_load(f)
        except FileNotFoundError:
            print(f"⚠️  Policy file not found: {policy_path}, using defaults")
            return self._get_default_policy()

    def _get_default_policy(self) -> Dict:
        """Return default security policy"""
        return {
            'vulnerability_policy': {
                'max_critical': 0,
                'max_high': 0,
                'max_medium': 10,
                'max_low': 50
            },
            'secrets_policy': {
                'fail_on_secrets': True
            },
            'sast_policy': {
                'max_critical': 0,
                'max_high': 0,
                'max_medium': 5,
                'max_low': 20
            },
            'container_policy': {
                'max_critical_vulns': 0,
                'max_high_vulns': 0,
                'max_medium_vulns': 10
            },
            'iac_policy': {
                'max_critical': 0,
                'max_high': 0,
                'max_medium': 5,
                'max_low': 20
            }
        }

    def load_scan_results(self):
        """Load all security scan results from artifacts"""
        print(f"📂 Loading scan results from {self.scan_dir}")

        # Load secret detection results
        self._load_gitleaks()
        self._load_trufflehog()

        # Load dependency scan results
        self._load_safety()
        self._load_npm_audit()
        self._load_pip_audit()

        # Load SAST results
        self._load_semgrep()
        self._load_bandit()
        self._load_eslint()

        # Load container scan results
        self._load_trivy()
        self._load_grype()

        # Load IaC scan results
        self._load_checkov()
        self._load_tfsec()
        self._load_kics()

    def _load_json_file(self, pattern: str) -> List[Dict]:
        """Load JSON files matching pattern"""
        results = []
        for file_path in self.scan_dir.rglob(pattern):
            try:
                with open(file_path, 'r') as f:
                    data = json.load(f)
                    results.append(data)
            except (json.JSONDecodeError, FileNotFoundError) as e:
                print(f"⚠️  Could not load {file_path}: {e}")
        return results

    def _load_gitleaks(self):
        """Load Gitleaks secret detection results"""
        for data in self._load_json_file('**/gitleaks-report.json'):
            if isinstance(data, list):
                for finding in data:
                    self.findings['secrets'].append({
                        'tool': 'gitleaks',
                        'type': finding.get('RuleID', 'unknown'),
                        'file': finding.get('File', ''),
                        'line': finding.get('StartLine', 0),
                        'secret': finding.get('Secret', '***')[:10] + '...',
                        'severity': 'CRITICAL'
                    })

    def _load_trufflehog(self):
        """Load TruffleHog secret detection results"""
        for data in self._load_json_file('**/trufflehog*.json'):
            if isinstance(data, dict):
                for finding in data.get('results', []):
                    self.findings['secrets'].append({
                        'tool': 'trufflehog',
                        'type': finding.get('detector', 'unknown'),
                        'file': finding.get('source', ''),
                        'verified': finding.get('verified', False),
                        'severity': 'CRITICAL' if finding.get('verified') else 'HIGH'
                    })

    def _load_safety(self):
        """Load Safety dependency scan results"""
        for data in self._load_json_file('**/safety-report.json'):
            for vuln in data.get('vulnerabilities', []):
                self.findings['dependencies'].append({
                    'tool': 'safety',
                    'package': vuln.get('package', ''),
                    'version': vuln.get('installed_version', ''),
                    'vulnerability': vuln.get('vulnerability', ''),
                    'severity': vuln.get('severity', 'MEDIUM').upper(),
                    'cve': vuln.get('cve', '')
                })

    def _load_npm_audit(self):
        """Load npm audit results"""
        for data in self._load_json_file('**/npm-audit-report.json'):
            for vuln_id, vuln in data.get('vulnerabilities', {}).items():
                self.findings['dependencies'].append({
                    'tool': 'npm-audit',
                    'package': vuln.get('name', ''),
                    'severity': vuln.get('severity', 'medium').upper(),
                    'title': vuln.get('title', ''),
                    'cve': vuln.get('cve', [])
                })

    def _load_pip_audit(self):
        """Load pip-audit results"""
        for data in self._load_json_file('**/pip-audit-report.json'):
            if isinstance(data, list):
                for vuln in data:
                    self.findings['dependencies'].append({
                        'tool': 'pip-audit',
                        'package': vuln.get('name', ''),
                        'version': vuln.get('version', ''),
                        'vulnerability': vuln.get('id', ''),
                        'severity': 'HIGH'  # pip-audit doesn't provide severity
                    })

    def _load_semgrep(self):
        """Load Semgrep SAST results"""
        for data in self._load_json_file('**/semgrep*.json'):
            for result in data.get('results', []):
                severity = result.get('extra', {}).get('severity', 'INFO').upper()
                self.findings['sast'].append({
                    'tool': 'semgrep',
                    'rule': result.get('check_id', ''),
                    'file': result.get('path', ''),
                    'line': result.get('start', {}).get('line', 0),
                    'message': result.get('extra', {}).get('message', ''),
                    'severity': severity if severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] else 'MEDIUM',
                    'cwe': result.get('extra', {}).get('metadata', {}).get('cwe', '')
                })

    def _load_bandit(self):
        """Load Bandit SAST results"""
        for data in self._load_json_file('**/bandit-report.json'):
            for result in data.get('results', []):
                severity_map = {
                    'LOW': 'LOW',
                    'MEDIUM': 'MEDIUM',
                    'HIGH': 'HIGH'
                }
                self.findings['sast'].append({
                    'tool': 'bandit',
                    'rule': result.get('test_id', ''),
                    'file': result.get('filename', ''),
                    'line': result.get('line_number', 0),
                    'message': result.get('issue_text', ''),
                    'severity': severity_map.get(result.get('issue_severity', 'MEDIUM').upper(), 'MEDIUM'),
                    'cwe': result.get('issue_cwe', {}).get('id', '')
                })

    def _load_eslint(self):
        """Load ESLint security results"""
        for data in self._load_json_file('**/eslint-security-report.json'):
            if isinstance(data, list):
                for file_result in data:
                    for message in file_result.get('messages', []):
                        severity_map = {1: 'LOW', 2: 'MEDIUM'}
                        self.findings['sast'].append({
                            'tool': 'eslint',
                            'rule': message.get('ruleId', ''),
                            'file': file_result.get('filePath', ''),
                            'line': message.get('line', 0),
                            'message': message.get('message', ''),
                            'severity': severity_map.get(message.get('severity', 1), 'MEDIUM')
                        })

    def _load_trivy(self):
        """Load Trivy container scan results"""
        for data in self._load_json_file('**/trivy*.json'):
            for result in data.get('Results', []):
                for vuln in result.get('Vulnerabilities', []):
                    self.findings['container'].append({
                        'tool': 'trivy',
                        'package': vuln.get('PkgName', ''),
                        'version': vuln.get('InstalledVersion', ''),
                        'vulnerability': vuln.get('VulnerabilityID', ''),
                        'severity': vuln.get('Severity', 'MEDIUM').upper(),
                        'fixed_version': vuln.get('FixedVersion', 'N/A'),
                        'title': vuln.get('Title', '')
                    })

    def _load_grype(self):
        """Load Grype container scan results"""
        for data in self._load_json_file('**/grype*.json'):
            for match in data.get('matches', []):
                self.findings['container'].append({
                    'tool': 'grype',
                    'package': match.get('artifact', {}).get('name', ''),
                    'version': match.get('artifact', {}).get('version', ''),
                    'vulnerability': match.get('vulnerability', {}).get('id', ''),
                    'severity': match.get('vulnerability', {}).get('severity', 'Medium').upper(),
                    'fixed_version': match.get('vulnerability', {}).get('fixedInVersion', 'N/A')
                })

    def _load_checkov(self):
        """Load Checkov IaC scan results"""
        for data in self._load_json_file('**/checkov-report.json'):
            for result in data.get('results', {}).get('failed_checks', []):
                severity_map = {
                    'CRITICAL': 'CRITICAL',
                    'HIGH': 'HIGH',
                    'MEDIUM': 'MEDIUM',
                    'LOW': 'LOW'
                }
                self.findings['iac'].append({
                    'tool': 'checkov',
                    'check': result.get('check_id', ''),
                    'file': result.get('file_path', ''),
                    'resource': result.get('resource', ''),
                    'message': result.get('check_name', ''),
                    'severity': severity_map.get(result.get('severity', 'MEDIUM').upper(), 'MEDIUM')
                })

    def _load_tfsec(self):
        """Load tfsec results"""
        for data in self._load_json_file('**/tfsec-report.json'):
            for result in data.get('results', []):
                self.findings['iac'].append({
                    'tool': 'tfsec',
                    'check': result.get('rule_id', ''),
                    'file': result.get('location', {}).get('filename', ''),
                    'line': result.get('location', {}).get('start_line', 0),
                    'message': result.get('description', ''),
                    'severity': result.get('severity', 'MEDIUM').upper()
                })

    def _load_kics(self):
        """Load KICS results"""
        for data in self._load_json_file('**/kics-report.json'):
            for query in data.get('queries', []):
                for file in query.get('files', []):
                    self.findings['iac'].append({
                        'tool': 'kics',
                        'check': query.get('query_id', ''),
                        'file': file.get('file_name', ''),
                        'line': file.get('line', 0),
                        'message': query.get('query_name', ''),
                        'severity': query.get('severity', 'MEDIUM').upper()
                    })

    def enforce_policies(self) -> bool:
        """Enforce security policies and collect violations"""
        print("\n🔒 Enforcing security policies...")

        passed = True

        # Check secrets policy
        if self.findings['secrets']:
            secret_count = len(self.findings['secrets'])
            if self.policy_config.get('secrets_policy', {}).get('fail_on_secrets', True):
                self.violations.append({
                    'policy': 'secrets_policy',
                    'message': f'Found {secret_count} secrets in code',
                    'severity': 'CRITICAL',
                    'count': secret_count
                })
                passed = False

        # Check vulnerability policy
        vuln_policy = self.policy_config.get('vulnerability_policy', {})
        vuln_counts = self._count_by_severity(self.findings['dependencies'])

        for severity, max_allowed in [
            ('CRITICAL', vuln_policy.get('max_critical', 0)),
            ('HIGH', vuln_policy.get('max_high', 0)),
            ('MEDIUM', vuln_policy.get('max_medium', 10)),
            ('LOW', vuln_policy.get('max_low', 50))
        ]:
            count = vuln_counts.get(severity, 0)
            if count > max_allowed:
                self.violations.append({
                    'policy': 'vulnerability_policy',
                    'message': f'{severity} vulnerabilities: {count} (max allowed: {max_allowed})',
                    'severity': severity,
                    'count': count,
                    'max_allowed': max_allowed
                })
                passed = False

        # Check SAST policy
        sast_policy = self.policy_config.get('sast_policy', {})
        sast_counts = self._count_by_severity(self.findings['sast'])

        for severity, max_allowed in [
            ('CRITICAL', sast_policy.get('max_critical', 0)),
            ('HIGH', sast_policy.get('max_high', 0)),
            ('MEDIUM', sast_policy.get('max_medium', 5)),
            ('LOW', sast_policy.get('max_low', 20))
        ]:
            count = sast_counts.get(severity, 0)
            if count > max_allowed:
                self.violations.append({
                    'policy': 'sast_policy',
                    'message': f'{severity} SAST findings: {count} (max allowed: {max_allowed})',
                    'severity': severity,
                    'count': count,
                    'max_allowed': max_allowed
                })
                passed = False

        # Check container policy
        container_policy = self.policy_config.get('container_policy', {})
        container_counts = self._count_by_severity(self.findings['container'])

        for severity, max_allowed in [
            ('CRITICAL', container_policy.get('max_critical_vulns', 0)),
            ('HIGH', container_policy.get('max_high_vulns', 0)),
            ('MEDIUM', container_policy.get('max_medium_vulns', 10))
        ]:
            count = container_counts.get(severity, 0)
            if count > max_allowed:
                self.violations.append({
                    'policy': 'container_policy',
                    'message': f'{severity} container vulnerabilities: {count} (max allowed: {max_allowed})',
                    'severity': severity,
                    'count': count,
                    'max_allowed': max_allowed
                })
                passed = False

        # Check IaC policy
        iac_policy = self.policy_config.get('iac_policy', {})
        iac_counts = self._count_by_severity(self.findings['iac'])

        for severity, max_allowed in [
            ('CRITICAL', iac_policy.get('max_critical', 0)),
            ('HIGH', iac_policy.get('max_high', 0)),
            ('MEDIUM', iac_policy.get('max_medium', 5)),
            ('LOW', iac_policy.get('max_low', 20))
        ]:
            count = iac_counts.get(severity, 0)
            if count > max_allowed:
                self.violations.append({
                    'policy': 'iac_policy',
                    'message': f'{severity} IaC issues: {count} (max allowed: {max_allowed})',
                    'severity': severity,
                    'count': count,
                    'max_allowed': max_allowed
                })
                passed = False

        return passed

    def _count_by_severity(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by severity"""
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for finding in findings:
            severity = finding.get('severity', 'MEDIUM').upper()
            if severity in counts:
                counts[severity] += 1
        return counts

    def generate_report(self, output_file: str):
        """Generate policy enforcement report"""
        report = {
            'timestamp': datetime.utcnow().isoformat(),
            'passed': len(self.violations) == 0,
            'summary': {
                'secrets': len(self.findings['secrets']),
                'dependencies': len(self.findings['dependencies']),
                'sast': len(self.findings['sast']),
                'container': len(self.findings['container']),
                'iac': len(self.findings['iac'])
            },
            'severity_breakdown': {
                'dependencies': self._count_by_severity(self.findings['dependencies']),
                'sast': self._count_by_severity(self.findings['sast']),
                'container': self._count_by_severity(self.findings['container']),
                'iac': self._count_by_severity(self.findings['iac'])
            },
            'violations': self.violations,
            'findings': self.findings
        }

        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)

        print(f"\n📄 Report generated: {output_file}")
        return report

    def print_summary(self):
        """Print policy enforcement summary"""
        print("\n" + "="*80)
        print("SECURITY POLICY ENFORCEMENT SUMMARY")
        print("="*80)

        print(f"\n📊 Findings Summary:")
        print(f"  • Secrets: {len(self.findings['secrets'])}")
        print(f"  • Dependencies: {len(self.findings['dependencies'])}")
        print(f"  • SAST: {len(self.findings['sast'])}")
        print(f"  • Container: {len(self.findings['container'])}")
        print(f"  • IaC: {len(self.findings['iac'])}")

        if self.violations:
            print(f"\n❌ Policy Violations ({len(self.violations)}):")
            for i, violation in enumerate(self.violations, 1):
                print(f"  {i}. [{violation['severity']}] {violation['policy']}: {violation['message']}")
        else:
            print(f"\n✅ All security policies passed!")

        print("="*80 + "\n")


def main():
    parser = argparse.ArgumentParser(description='Enforce security policies on scan results')
    parser.add_argument('--scan-dir', required=True, help='Directory containing scan results')
    parser.add_argument('--policy-config', default='security-tools/config/security-policy.yml',
                        help='Path to security policy configuration')
    parser.add_argument('--output', default='policy-results.json',
                        help='Output file for policy results')

    args = parser.parse_args()

    enforcer = PolicyEnforcer(args.scan_dir, args.policy_config)
    enforcer.load_scan_results()
    passed = enforcer.enforce_policies()
    report = enforcer.generate_report(args.output)
    enforcer.print_summary()

    sys.exit(0 if passed else 1)


if __name__ == '__main__':
    main()
