#!/usr/bin/env python3
"""
Slack Notification Service
Sends security scan results to Slack
"""

import argparse
import json
import os
import sys
import requests
from datetime import datetime
from pathlib import Path


class SlackNotifier:
    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url

    def send_notification(self, report_file: str, status: str):
        """Send notification to Slack"""
        try:
            with open(report_file, 'r') as f:
                report = json.load(f)
        except FileNotFoundError:
            print(f"⚠️  Report file not found: {report_file}")
            return

        message = self._build_message(report, status)
        self._send_to_slack(message)

    def _build_message(self, report: Dict, status: str) -> Dict:
        """Build Slack message payload"""
        passed = report.get('passed', False)
        summary = report.get('summary', {})
        severity_breakdown = report.get('severity_breakdown', {})
        violations = report.get('violations', [])

        # Determine color based on status
        if passed and status == 'success':
            color = '#28a745'  # Green
            emoji = '✅'
            status_text = 'PASSED'
        elif status == 'failure':
            color = '#dc3545'  # Red
            emoji = '❌'
            status_text = 'FAILED'
        else:
            color = '#ffc107'  # Yellow
            emoji = '⚠️'
            status_text = 'WARNING'

        # Build message blocks
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{emoji} DevSecOps Security Scan {status_text}",
                    "emoji": True
                }
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Status:*\n{status_text}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Timestamp:*\n{report.get('timestamp', 'N/A')}"
                    }
                ]
            },
            {
                "type": "divider"
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*📊 Findings Summary*"
                }
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*🔐 Secrets:* {summary.get('secrets', 0)}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*📦 Dependencies:* {summary.get('dependencies', 0)}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*🔍 SAST:* {summary.get('sast', 0)}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*🐳 Container:* {summary.get('container', 0)}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*⚙️ IaC:* {summary.get('iac', 0)}"
                    }
                ]
            }
        ]

        # Add severity breakdown
        if severity_breakdown:
            severity_text = "*Severity Breakdown:*\n"
            for category, severities in severity_breakdown.items():
                critical = severities.get('CRITICAL', 0)
                high = severities.get('HIGH', 0)
                medium = severities.get('MEDIUM', 0)
                low = severities.get('LOW', 0)

                if critical + high + medium + low > 0:
                    severity_text += f"• *{category}:* "
                    parts = []
                    if critical > 0:
                        parts.append(f"🔴 {critical} Critical")
                    if high > 0:
                        parts.append(f"🟠 {high} High")
                    if medium > 0:
                        parts.append(f"🟡 {medium} Medium")
                    if low > 0:
                        parts.append(f"🟢 {low} Low")
                    severity_text += ", ".join(parts) + "\n"

            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": severity_text
                }
            })

        # Add violations
        if violations:
            blocks.append({"type": "divider"})
            violations_text = f"*❌ Policy Violations ({len(violations)}):*\n"
            for i, violation in enumerate(violations[:5], 1):  # Show first 5
                violations_text += f"{i}. *[{violation.get('severity')}]* {violation.get('message')}\n"

            if len(violations) > 5:
                violations_text += f"\n_...and {len(violations) - 5} more violations_"

            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": violations_text
                }
            })

        # Add actions
        github_repo = os.environ.get('GITHUB_REPOSITORY', '')
        github_run_id = os.environ.get('GITHUB_RUN_ID', '')

        if github_repo and github_run_id:
            blocks.append({
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": "View Pipeline Run",
                            "emoji": True
                        },
                        "url": f"https://github.com/{github_repo}/actions/runs/{github_run_id}"
                    }
                ]
            })

        return {
            "username": "DevSecOps Bot",
            "icon_emoji": ":shield:",
            "attachments": [
                {
                    "color": color,
                    "blocks": blocks
                }
            ]
        }

    def _send_to_slack(self, message: Dict):
        """Send message to Slack webhook"""
        try:
            response = requests.post(
                self.webhook_url,
                json=message,
                headers={'Content-Type': 'application/json'}
            )

            if response.status_code == 200:
                print("✅ Slack notification sent successfully")
            else:
                print(f"❌ Failed to send Slack notification: {response.status_code} - {response.text}")

        except Exception as e:
            print(f"❌ Error sending Slack notification: {e}")


def main():
    parser = argparse.ArgumentParser(description='Send security scan results to Slack')
    parser.add_argument('--report', required=True, help='Policy results JSON file')
    parser.add_argument('--status', default='success', choices=['success', 'failure', 'warning'],
                        help='Pipeline status')

    args = parser.parse_args()

    webhook_url = os.environ.get('SLACK_WEBHOOK_URL')
    if not webhook_url:
        print("⚠️  SLACK_WEBHOOK_URL not configured. Skipping notification.")
        sys.exit(0)

    notifier = SlackNotifier(webhook_url)
    notifier.send_notification(args.report, args.status)


if __name__ == '__main__':
    main()
