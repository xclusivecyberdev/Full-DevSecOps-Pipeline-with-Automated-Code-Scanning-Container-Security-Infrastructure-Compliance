#!/usr/bin/env python3
"""
Automatic Ticket Creator
Creates GitHub Issues and Jira tickets for security findings
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List
import requests
from datetime import datetime


class TicketCreator:
    def __init__(self, remediation_plan_file: str):
        self.remediation_plan = self._load_plan(remediation_plan_file)
        self.github_token = os.environ.get('GITHUB_TOKEN')
        self.github_repo = os.environ.get('GITHUB_REPOSITORY')
        self.jira_url = os.environ.get('JIRA_URL')
        self.jira_user = os.environ.get('JIRA_USER')
        self.jira_token = os.environ.get('JIRA_TOKEN')
        self.jira_project = os.environ.get('JIRA_PROJECT', 'SEC')

    def _load_plan(self, plan_file: str) -> Dict:
        """Load remediation plan"""
        try:
            with open(plan_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            print(f"❌ Remediation plan not found: {plan_file}")
            sys.exit(1)

    def create_github_issues(self):
        """Create GitHub issues for security findings"""
        if not self.github_token or not self.github_repo:
            print("⚠️  GitHub credentials not configured. Skipping GitHub issue creation.")
            return

        print(f"🐙 Creating GitHub issues for repository: {self.github_repo}")

        headers = {
            'Authorization': f'token {self.github_token}',
            'Accept': 'application/vnd.github.v3+json'
        }

        base_url = f'https://api.github.com/repos/{self.github_repo}'
        created_count = 0
        skipped_count = 0

        for remediation in self.remediations_to_ticket():
            # Check if issue already exists
            search_url = f'{base_url}/issues'
            search_params = {
                'state': 'open',
                'labels': 'security,' + remediation['type']
            }

            existing_response = requests.get(search_url, headers=headers, params=search_params)
            if existing_response.status_code == 200:
                existing_issues = existing_response.json()
                issue_title = self._generate_issue_title(remediation)

                # Check if similar issue exists
                if any(issue['title'] == issue_title for issue in existing_issues):
                    print(f"   ⏭️  Skipping (already exists): {issue_title}")
                    skipped_count += 1
                    continue

            # Create new issue
            issue_data = {
                'title': issue_title,
                'body': self._generate_issue_body(remediation),
                'labels': self._generate_labels(remediation)
            }

            response = requests.post(f'{base_url}/issues', headers=headers, json=issue_data)

            if response.status_code == 201:
                issue_url = response.json()['html_url']
                print(f"   ✅ Created: {issue_url}")
                created_count += 1
            else:
                print(f"   ❌ Failed to create issue: {response.status_code} - {response.text}")

        print(f"\n📊 GitHub Issues Summary: {created_count} created, {skipped_count} skipped")

    def create_jira_tickets(self):
        """Create Jira tickets for security findings"""
        if not all([self.jira_url, self.jira_user, self.jira_token]):
            print("⚠️  Jira credentials not configured. Skipping Jira ticket creation.")
            return

        print(f"🎫 Creating Jira tickets in project: {self.jira_project}")

        auth = (self.jira_user, self.jira_token)
        headers = {
            'Content-Type': 'application/json'
        }

        created_count = 0
        failed_count = 0

        for remediation in self.remediations_to_ticket():
            ticket_data = {
                'fields': {
                    'project': {'key': self.jira_project},
                    'summary': self._generate_issue_title(remediation),
                    'description': self._generate_jira_description(remediation),
                    'issuetype': {'name': 'Bug'},
                    'priority': {'name': self._map_priority_to_jira(remediation['priority'])},
                    'labels': [
                        'security',
                        remediation['type'],
                        remediation['severity'].lower()
                    ]
                }
            }

            response = requests.post(
                f'{self.jira_url}/rest/api/2/issue',
                auth=auth,
                headers=headers,
                json=ticket_data
            )

            if response.status_code == 201:
                ticket_key = response.json()['key']
                print(f"   ✅ Created: {ticket_key}")
                created_count += 1
            else:
                print(f"   ❌ Failed to create ticket: {response.status_code}")
                failed_count += 1

        print(f"\n📊 Jira Tickets Summary: {created_count} created, {failed_count} failed")

    def remediations_to_ticket(self) -> List[Dict]:
        """Filter remediations that should generate tickets"""
        # Only create tickets for CRITICAL and HIGH severity issues
        return [
            r for r in self.remediation_plan.get('remediations', [])
            if r.get('severity', '').upper() in ['CRITICAL', 'HIGH']
        ]

    def _generate_issue_title(self, remediation: Dict) -> str:
        """Generate issue title"""
        severity = remediation.get('severity', 'MEDIUM')
        issue_type = remediation.get('type', 'security')
        issue = remediation.get('issue', 'Security issue detected')

        return f"[{severity}] [{issue_type.upper()}] {issue[:80]}"

    def _generate_issue_body(self, remediation: Dict) -> str:
        """Generate GitHub issue body"""
        body = f"""## 🔒 Security Issue Detected

**Severity:** {remediation.get('severity', 'MEDIUM')}
**Type:** {remediation.get('type', 'security')}
**Priority:** {remediation.get('priority', 'P2')}
**Estimated Effort:** {remediation.get('effort', 'Medium')}

### 📝 Description

{remediation.get('issue', 'Security issue detected')}

"""

        if remediation.get('file'):
            body += f"**File:** `{remediation['file']}`\n"
        if remediation.get('line'):
            body += f"**Line:** {remediation['line']}\n"
        if remediation.get('rule'):
            body += f"**Rule:** {remediation['rule']}\n"
        if remediation.get('cwe'):
            body += f"**CWE:** {remediation['cwe']}\n"

        body += "\n### 🔧 Remediation Steps\n\n"
        for step in remediation.get('remediation', []):
            body += f"{step}\n"

        if remediation.get('code_example'):
            body += f"\n### 💡 Code Example\n\n```\n{remediation['code_example']}\n```\n"

        body += "\n### 📚 References\n\n"
        if remediation.get('cwe'):
            body += f"- [CWE-{remediation['cwe']}](https://cwe.mitre.org/data/definitions/{remediation['cwe']}.html)\n"
        body += "- [OWASP Top 10](https://owasp.org/www-project-top-ten/)\n"
        body += "- [DevSecOps Best Practices](https://owasp.org/www-project-devsecops-guideline/)\n"

        body += "\n---\n*Auto-generated by DevSecOps Pipeline*"

        return body

    def _generate_jira_description(self, remediation: Dict) -> str:
        """Generate Jira ticket description"""
        desc = f"h2. Security Issue Detected\n\n"
        desc += f"*Severity:* {remediation.get('severity', 'MEDIUM')}\n"
        desc += f"*Type:* {remediation.get('type', 'security')}\n"
        desc += f"*Priority:* {remediation.get('priority', 'P2')}\n\n"

        desc += f"h3. Description\n\n{remediation.get('issue', 'Security issue detected')}\n\n"

        if remediation.get('file'):
            desc += f"*File:* {{{{monospace}}}}{remediation['file']}{{{{monospace}}}}\n"

        desc += "\nh3. Remediation Steps\n\n"
        for i, step in enumerate(remediation.get('remediation', []), 1):
            desc += f"{i}. {step}\n"

        if remediation.get('code_example'):
            desc += f"\nh3. Code Example\n\n{{{{code}}}}\n{remediation['code_example']}\n{{{{code}}}}\n"

        return desc

    def _generate_labels(self, remediation: Dict) -> List[str]:
        """Generate GitHub labels"""
        labels = ['security', remediation.get('type', 'security')]

        severity = remediation.get('severity', 'MEDIUM').lower()
        labels.append(f'severity:{severity}')

        priority = remediation.get('priority', 'P2')
        labels.append(f'priority:{priority}')

        return labels

    def _map_priority_to_jira(self, priority: str) -> str:
        """Map priority to Jira priority names"""
        mapping = {
            'P0': 'Highest',
            'P1': 'High',
            'P2': 'Medium',
            'P3': 'Low'
        }
        return mapping.get(priority, 'Medium')


def main():
    parser = argparse.ArgumentParser(description='Create tickets for security findings')
    parser.add_argument('--remediation-plan', required=True, help='Remediation plan JSON file')
    parser.add_argument('--create-github-issues', action='store_true', help='Create GitHub issues')
    parser.add_argument('--create-jira-tickets', action='store_true', help='Create Jira tickets')

    args = parser.parse_args()

    creator = TicketCreator(args.remediation_plan)

    if args.create_github_issues:
        creator.create_github_issues()

    if args.create_jira_tickets:
        creator.create_jira_tickets()

    if not args.create_github_issues and not args.create_jira_tickets:
        print("⚠️  No ticket system selected. Use --create-github-issues or --create-jira-tickets")


if __name__ == '__main__':
    main()
