#!/usr/bin/env python3
"""
Security Metrics Storage Script
Stores security scan metrics in dashboard database
"""

import argparse
import json
import os
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, List
import requests


class MetricsStorage:
    def __init__(self, results_dir: str, pipeline_run: str, commit_sha: str, branch: str):
        self.results_dir = Path(results_dir)
        self.pipeline_run = pipeline_run
        self.commit_sha = commit_sha
        self.branch = branch
        self.dashboard_api_url = os.environ.get('DASHBOARD_API_URL')
        self.dashboard_api_key = os.environ.get('DASHBOARD_API_KEY')

    def collect_metrics(self) -> Dict:
        """Collect all metrics from scan results"""
        metrics = {
            'timestamp': datetime.utcnow().isoformat(),
            'pipeline_run': self.pipeline_run,
            'commit_sha': self.commit_sha,
            'branch': self.branch,
            'repository': os.environ.get('GITHUB_REPOSITORY', 'unknown'),
            'metrics': {}
        }

        # Load policy results
        policy_file = self.results_dir / 'security-reports' / 'policy-results.json'
        if policy_file.exists():
            with open(policy_file, 'r') as f:
                policy_data = json.load(f)

            metrics['passed'] = policy_data.get('passed', False)
            metrics['summary'] = policy_data.get('summary', {})
            metrics['severity_breakdown'] = policy_data.get('severity_breakdown', {})
            metrics['violations_count'] = len(policy_data.get('violations', []))

            # Calculate total vulnerabilities
            total_vulns = 0
            critical_vulns = 0
            high_vulns = 0

            for category, severities in policy_data.get('severity_breakdown', {}).items():
                total_vulns += sum(severities.values())
                critical_vulns += severities.get('CRITICAL', 0)
                high_vulns += severities.get('HIGH', 0)

            metrics['metrics']['total_vulnerabilities'] = total_vulns
            metrics['metrics']['critical_vulnerabilities'] = critical_vulns
            metrics['metrics']['high_vulnerabilities'] = high_vulns
            metrics['metrics']['secrets_found'] = policy_data.get('summary', {}).get('secrets', 0)

        # Add SBOM metrics
        sbom_file = self.results_dir / 'sbom-reports' / 'sbom-cyclonedx.json'
        if sbom_file.exists():
            with open(sbom_file, 'r') as f:
                sbom_data = json.load(f)
            metrics['metrics']['total_components'] = len(sbom_data.get('components', []))

        # Calculate security score (0-100)
        metrics['security_score'] = self._calculate_security_score(metrics)

        return metrics

    def _calculate_security_score(self, metrics: Dict) -> int:
        """Calculate overall security score"""
        score = 100

        # Deduct points for findings
        m = metrics.get('metrics', {})

        # Critical vulnerabilities: -20 points each
        score -= m.get('critical_vulnerabilities', 0) * 20

        # High vulnerabilities: -10 points each
        score -= m.get('high_vulnerabilities', 0) * 10

        # Medium vulnerabilities: -2 points each (max -20)
        medium_deduction = min(m.get('medium_vulnerabilities', 0) * 2, 20)
        score -= medium_deduction

        # Secrets: -30 points each
        score -= m.get('secrets_found', 0) * 30

        # Violations: -15 points each
        score -= metrics.get('violations_count', 0) * 15

        # Ensure score is between 0 and 100
        return max(0, min(100, score))

    def store_to_dashboard(self, metrics: Dict):
        """Store metrics to dashboard API"""
        if not self.dashboard_api_url or not self.dashboard_api_key:
            print("⚠️  Dashboard API not configured. Storing metrics locally.")
            self._store_locally(metrics)
            return

        try:
            headers = {
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {self.dashboard_api_key}'
            }

            response = requests.post(
                f'{self.dashboard_api_url}/api/metrics',
                headers=headers,
                json=metrics
            )

            if response.status_code in [200, 201]:
                print(f"✅ Metrics stored to dashboard: {self.dashboard_api_url}")
            else:
                print(f"⚠️  Failed to store metrics: {response.status_code}")
                self._store_locally(metrics)

        except Exception as e:
            print(f"❌ Error storing metrics to dashboard: {e}")
            self._store_locally(metrics)

    def _store_locally(self, metrics: Dict):
        """Store metrics locally as JSON"""
        output_dir = Path('security-metrics')
        output_dir.mkdir(exist_ok=True)

        filename = f"metrics-{self.pipeline_run}.json"
        output_file = output_dir / filename

        with open(output_file, 'w') as f:
            json.dump(metrics, f, indent=2)

        print(f"📊 Metrics stored locally: {output_file}")


def main():
    parser = argparse.ArgumentParser(description='Store security metrics')
    parser.add_argument('--results-dir', required=True, help='Directory containing scan results')
    parser.add_argument('--pipeline-run', required=True, help='Pipeline run ID')
    parser.add_argument('--commit-sha', required=True, help='Commit SHA')
    parser.add_argument('--branch', required=True, help='Branch name')

    args = parser.parse_args()

    storage = MetricsStorage(
        args.results_dir,
        args.pipeline_run,
        args.commit_sha,
        args.branch
    )

    metrics = storage.collect_metrics()
    storage.store_to_dashboard(metrics)

    # Print summary
    print("\n" + "="*80)
    print("SECURITY METRICS SUMMARY")
    print("="*80)
    print(f"Security Score: {metrics.get('security_score', 0)}/100")
    print(f"Total Vulnerabilities: {metrics['metrics'].get('total_vulnerabilities', 0)}")
    print(f"Critical: {metrics['metrics'].get('critical_vulnerabilities', 0)}")
    print(f"High: {metrics['metrics'].get('high_vulnerabilities', 0)}")
    print(f"Secrets Found: {metrics['metrics'].get('secrets_found', 0)}")
    print(f"Status: {'✅ PASSED' if metrics.get('passed') else '❌ FAILED'}")
    print("="*80 + "\n")


if __name__ == '__main__':
    main()
