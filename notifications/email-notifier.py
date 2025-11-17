#!/usr/bin/env python3
"""
Email Notification Service
Sends security scan results via email
"""

import argparse
import os
import sys
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from pathlib import Path


class EmailNotifier:
    def __init__(self):
        self.smtp_host = os.environ.get('SMTP_HOST', 'smtp.gmail.com')
        self.smtp_port = int(os.environ.get('SMTP_PORT', '587'))
        self.smtp_user = os.environ.get('SMTP_USER')
        self.smtp_password = os.environ.get('SMTP_PASSWORD')
        self.email_from = os.environ.get('EMAIL_FROM', self.smtp_user)
        self.email_to = os.environ.get('EMAIL_TO', '').split(',')

    def send_notification(self, report_file: str, status: str):
        """Send email notification"""
        if not all([self.smtp_user, self.smtp_password, self.email_to]):
            print("⚠️  Email configuration incomplete. Skipping email notification.")
            return

        try:
            with open(report_file, 'r') as f:
                report_content = f.read()
        except FileNotFoundError:
            print(f"⚠️  Report file not found: {report_file}")
            return

        subject = self._generate_subject(status)
        body = self._generate_body(report_content, status)

        self._send_email(subject, body, report_file)

    def _generate_subject(self, status: str) -> str:
        """Generate email subject"""
        github_repo = os.environ.get('GITHUB_REPOSITORY', 'DevSecOps Pipeline')
        github_ref = os.environ.get('GITHUB_REF_NAME', 'unknown')

        if status == 'success':
            emoji = '✅'
            status_text = 'PASSED'
        elif status == 'failure':
            emoji = '❌'
            status_text = 'FAILED'
        else:
            emoji = '⚠️'
            status_text = 'WARNING'

        return f"{emoji} Security Scan {status_text} - {github_repo} ({github_ref})"

    def _generate_body(self, report_content: str, status: str) -> str:
        """Generate email body (HTML)"""
        github_repo = os.environ.get('GITHUB_REPOSITORY', 'Unknown')
        github_run_id = os.environ.get('GITHUB_RUN_ID', '')
        github_sha = os.environ.get('GITHUB_SHA', 'unknown')[:7]

        if status == 'success':
            status_color = '#28a745'
            status_text = 'PASSED ✅'
        elif status == 'failure':
            status_color = '#dc3545'
            status_text = 'FAILED ❌'
        else:
            status_color = '#ffc107'
            status_text = 'WARNING ⚠️'

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 800px;
            margin: 0 auto;
            padding: 20px;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 20px;
        }}
        .status {{
            display: inline-block;
            background: {status_color};
            color: white;
            padding: 8px 20px;
            border-radius: 20px;
            font-weight: bold;
            margin-top: 10px;
        }}
        .info {{
            background: #f8f9fa;
            border-left: 4px solid #667eea;
            padding: 15px;
            margin: 20px 0;
        }}
        .info-item {{
            margin: 8px 0;
        }}
        .info-label {{
            font-weight: bold;
            display: inline-block;
            width: 120px;
        }}
        .button {{
            display: inline-block;
            background: #667eea;
            color: white;
            padding: 12px 24px;
            text-decoration: none;
            border-radius: 6px;
            margin-top: 20px;
        }}
        .footer {{
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            text-align: center;
            color: #666;
            font-size: 0.9em;
        }}
        .report-attachment {{
            background: #fff3cd;
            border: 1px solid #ffc107;
            padding: 15px;
            border-radius: 6px;
            margin: 20px 0;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ DevSecOps Security Scan Report</h1>
        <div class="status">{status_text}</div>
    </div>

    <div class="info">
        <div class="info-item">
            <span class="info-label">Repository:</span>
            <span>{github_repo}</span>
        </div>
        <div class="info-item">
            <span class="info-label">Commit:</span>
            <span>{github_sha}</span>
        </div>
        <div class="info-item">
            <span class="info-label">Status:</span>
            <span style="color: {status_color}; font-weight: bold;">{status_text}</span>
        </div>
    </div>

    <div class="report-attachment">
        <strong>📄 Security Report</strong>
        <p>A detailed security report has been attached to this email. Please review it carefully.</p>
    </div>

    <p>
        The security scan has completed with status: <strong>{status_text}</strong>
    </p>

    <p>
        Please review the attached report for detailed findings and recommended remediations.
    </p>
"""

        if github_run_id:
            html += f"""
    <a href="https://github.com/{github_repo}/actions/runs/{github_run_id}" class="button">
        View Pipeline Run
    </a>
"""

        html += """
    <div class="footer">
        <p>This is an automated notification from the DevSecOps Pipeline</p>
        <p>🛡️ Security is everyone's responsibility</p>
    </div>
</body>
</html>
"""
        return html

    def _send_email(self, subject: str, body: str, attachment_file: str):
        """Send email with attachment"""
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = subject
            msg['From'] = self.email_from
            msg['To'] = ', '.join(self.email_to)

            # Add HTML body
            html_part = MIMEText(body, 'html')
            msg.attach(html_part)

            # Add attachment if it's HTML
            if attachment_file.endswith('.html'):
                try:
                    with open(attachment_file, 'r') as f:
                        attachment_content = f.read()
                    attachment = MIMEText(attachment_content, 'html')
                    attachment.add_header('Content-Disposition', 'attachment',
                                          filename=f'security-report-{Path(attachment_file).name}')
                    msg.attach(attachment)
                except Exception as e:
                    print(f"⚠️  Could not attach file: {e}")

            # Send email
            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_user, self.smtp_password)
                server.send_message(msg)

            print(f"✅ Email notification sent to: {', '.join(self.email_to)}")

        except Exception as e:
            print(f"❌ Failed to send email: {e}")


def main():
    parser = argparse.ArgumentParser(description='Send security scan results via email')
    parser.add_argument('--report', required=True, help='Report file (HTML)')
    parser.add_argument('--status', default='success', choices=['success', 'failure', 'warning'],
                        help='Pipeline status')

    args = parser.parse_args()

    notifier = EmailNotifier()
    notifier.send_notification(args.report, args.status)


if __name__ == '__main__':
    main()
