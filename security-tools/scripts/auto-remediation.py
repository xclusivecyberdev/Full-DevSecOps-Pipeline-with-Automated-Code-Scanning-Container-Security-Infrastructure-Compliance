#!/usr/bin/env python3
"""
Auto-Remediation Engine
Generates remediation suggestions for detected security issues
"""

import argparse
import json
from pathlib import Path
from typing import Dict, List, Any
from collections import defaultdict


class RemediationEngine:
    def __init__(self, scan_dir: str):
        self.scan_dir = Path(scan_dir)
        self.remediations = []

    def load_findings(self):
        """Load findings from policy results"""
        policy_file = self.scan_dir / 'policy-results.json'
        if policy_file.exists():
            with open(policy_file, 'r') as f:
                self.data = json.load(f)
        else:
            print(f"⚠️  No policy results found")
            self.data = {'findings': {}}

    def generate_remediations(self):
        """Generate remediation suggestions for all findings"""
        findings = self.data.get('findings', {})

        # Process secrets
        for secret in findings.get('secrets', []):
            self.remediations.append(self._remediate_secret(secret))

        # Process dependencies
        for dep in findings.get('dependencies', []):
            self.remediations.append(self._remediate_dependency(dep))

        # Process SAST
        for sast in findings.get('sast', []):
            self.remediations.append(self._remediate_sast(sast))

        # Process container vulnerabilities
        for container in findings.get('container', []):
            self.remediations.append(self._remediate_container(container))

        # Process IaC issues
        for iac in findings.get('iac', []):
            self.remediations.append(self._remediate_iac(iac))

    def _remediate_secret(self, finding: Dict) -> Dict:
        """Generate remediation for secret detection"""
        return {
            'type': 'secret',
            'severity': finding.get('severity', 'CRITICAL'),
            'file': finding.get('file', ''),
            'line': finding.get('line', 0),
            'issue': f"Secret detected: {finding.get('type', 'unknown')}",
            'remediation': [
                "1. Remove the hardcoded secret from the code immediately",
                "2. Invalidate/rotate the exposed credential",
                "3. Use environment variables or a secrets management system (e.g., AWS Secrets Manager, HashiCorp Vault)",
                "4. Add the file to .gitignore if it contains secrets",
                "5. Use git-secrets or similar tools to prevent future commits with secrets"
            ],
            'code_example': '''
# BAD
api_key = "sk-1234567890abcdef"

# GOOD
import os
api_key = os.environ.get("API_KEY")

# OR use a secrets manager
from boto3 import client
secrets = client('secretsmanager')
api_key = secrets.get_secret_value(SecretId='my-api-key')['SecretString']
            ''',
            'priority': 'P0',
            'effort': 'Low'
        }

    def _remediate_dependency(self, finding: Dict) -> Dict:
        """Generate remediation for dependency vulnerability"""
        package = finding.get('package', '')
        current_version = finding.get('version', '')
        vulnerability = finding.get('vulnerability', '')

        remediation_steps = [
            f"1. Update {package} to a patched version",
            "2. Run dependency update: pip install --upgrade {package} (for Python) or npm update {package} (for Node.js)",
            "3. Review changelog for breaking changes",
            "4. Test thoroughly after update",
            "5. If no patch available, consider alternative packages or implement mitigations"
        ]

        return {
            'type': 'dependency',
            'severity': finding.get('severity', 'MEDIUM'),
            'package': package,
            'current_version': current_version,
            'vulnerability': vulnerability,
            'issue': f"Vulnerable dependency: {package}@{current_version}",
            'remediation': remediation_steps,
            'code_example': f'''
# Update in requirements.txt (Python)
{package}>={current_version}

# Or in package.json (Node.js)
"{package}": "^latest-safe-version"

# Then run:
pip install -r requirements.txt --upgrade
# or
npm update
            ''',
            'priority': self._get_priority(finding.get('severity', 'MEDIUM')),
            'effort': 'Low to Medium'
        }

    def _remediate_sast(self, finding: Dict) -> Dict:
        """Generate remediation for SAST finding"""
        rule = finding.get('rule', '')
        message = finding.get('message', '')
        cwe = finding.get('cwe', '')

        remediations = {
            'sql-injection': [
                "1. Use parameterized queries or prepared statements",
                "2. Never concatenate user input directly into SQL",
                "3. Use ORM frameworks that handle escaping automatically",
                "4. Implement input validation and sanitization"
            ],
            'command-injection': [
                "1. Avoid using shell=True in subprocess calls",
                "2. Use subprocess with list arguments instead of string",
                "3. Validate and sanitize all user inputs",
                "4. Use allowlists for permitted commands"
            ],
            'xss': [
                "1. Escape all user-controlled data in HTML context",
                "2. Use Content Security Policy (CSP) headers",
                "3. Enable auto-escaping in template engines",
                "4. Sanitize user input on both client and server"
            ],
            'hardcoded-password': [
                "1. Remove hardcoded credentials",
                "2. Use environment variables or secrets management",
                "3. Implement proper authentication flows",
                "4. Never commit credentials to version control"
            ],
            'default': [
                f"1. Review and fix the security issue: {message}",
                "2. Follow OWASP guidelines for secure coding",
                "3. Implement input validation and output encoding",
                "4. Use security-focused libraries and frameworks"
            ]
        }

        remediation_key = self._map_rule_to_remediation(rule, cwe)
        remediation_steps = remediations.get(remediation_key, remediations['default'])

        return {
            'type': 'sast',
            'severity': finding.get('severity', 'MEDIUM'),
            'file': finding.get('file', ''),
            'line': finding.get('line', 0),
            'rule': rule,
            'cwe': cwe,
            'issue': message,
            'remediation': remediation_steps,
            'code_example': self._get_code_example(remediation_key),
            'priority': self._get_priority(finding.get('severity', 'MEDIUM')),
            'effort': 'Medium'
        }

    def _remediate_container(self, finding: Dict) -> Dict:
        """Generate remediation for container vulnerability"""
        package = finding.get('package', '')
        vulnerability = finding.get('vulnerability', '')
        fixed_version = finding.get('fixed_version', 'N/A')

        remediation_steps = [
            f"1. Update base image or {package} package",
            "2. Rebuild container image with updated dependencies",
            "3. Test the updated image thoroughly",
            "4. Scan the new image to verify fix"
        ]

        if fixed_version != 'N/A':
            remediation_steps.insert(1, f"   Fixed in version: {fixed_version}")
        else:
            remediation_steps.append("5. If no fix available, implement runtime mitigations or use alternative packages")

        return {
            'type': 'container',
            'severity': finding.get('severity', 'MEDIUM'),
            'package': package,
            'vulnerability': vulnerability,
            'fixed_version': fixed_version,
            'issue': f"Container vulnerability in {package}",
            'remediation': remediation_steps,
            'code_example': f'''
# Update Dockerfile
FROM alpine:latest  # Use latest secure base image

# Or update specific package
RUN apk update && apk upgrade {package}

# Rebuild
docker build -t myapp:latest .
docker scan myapp:latest
            ''',
            'priority': self._get_priority(finding.get('severity', 'MEDIUM')),
            'effort': 'Low'
        }

    def _remediate_iac(self, finding: Dict) -> Dict:
        """Generate remediation for IaC issue"""
        check = finding.get('check', '')
        message = finding.get('message', '')
        file = finding.get('file', '')

        remediations = {
            'encryption': [
                "1. Enable encryption at rest for the resource",
                "2. Use KMS keys for encryption",
                "3. Enable encryption in transit (TLS/SSL)",
                "4. Review compliance requirements"
            ],
            'public-access': [
                "1. Remove public access configuration",
                "2. Implement proper network segmentation",
                "3. Use security groups and NACLs",
                "4. Enable VPC endpoints where applicable"
            ],
            'logging': [
                "1. Enable logging for the resource",
                "2. Configure log retention policies",
                "3. Set up log monitoring and alerting",
                "4. Ensure logs are encrypted and access-controlled"
            ],
            'default': [
                f"1. Review and fix: {message}",
                "2. Follow cloud provider security best practices",
                "3. Implement infrastructure as code security scanning",
                "4. Use security baselines and templates"
            ]
        }

        remediation_key = self._map_iac_to_remediation(check, message)
        remediation_steps = remediations.get(remediation_key, remediations['default'])

        return {
            'type': 'iac',
            'severity': finding.get('severity', 'MEDIUM'),
            'file': file,
            'check': check,
            'resource': finding.get('resource', ''),
            'issue': message,
            'remediation': remediation_steps,
            'code_example': self._get_iac_example(remediation_key),
            'priority': self._get_priority(finding.get('severity', 'MEDIUM')),
            'effort': 'Low to Medium'
        }

    def _map_rule_to_remediation(self, rule: str, cwe: str) -> str:
        """Map SAST rule to remediation category"""
        rule_lower = rule.lower()
        if 'sql' in rule_lower or 'CWE-89' in cwe:
            return 'sql-injection'
        elif 'command' in rule_lower or 'CWE-78' in cwe:
            return 'command-injection'
        elif 'xss' in rule_lower or 'CWE-79' in cwe:
            return 'xss'
        elif 'password' in rule_lower or 'secret' in rule_lower:
            return 'hardcoded-password'
        return 'default'

    def _map_iac_to_remediation(self, check: str, message: str) -> str:
        """Map IaC check to remediation category"""
        combined = (check + message).lower()
        if 'encrypt' in combined:
            return 'encryption'
        elif 'public' in combined or '0.0.0.0' in combined:
            return 'public-access'
        elif 'log' in combined:
            return 'logging'
        return 'default'

    def _get_code_example(self, category: str) -> str:
        """Get code example for remediation category"""
        examples = {
            'sql-injection': '''
# BAD
query = f"SELECT * FROM users WHERE username = '{user_input}'"
cursor.execute(query)

# GOOD
query = "SELECT * FROM users WHERE username = %s"
cursor.execute(query, (user_input,))
            ''',
            'command-injection': '''
# BAD
import os
os.system(f"ls {user_input}")

# GOOD
import subprocess
subprocess.run(['ls', user_input], check=True)
            ''',
            'xss': '''
# BAD (Template)
<div>{{ user_input }}</div>

# GOOD
<div>{{ user_input | escape }}</div>

# JavaScript
const div = document.createElement('div');
div.textContent = userInput;  // Safe
            '''
        }
        return examples.get(category, '# Follow security best practices')

    def _get_iac_example(self, category: str) -> str:
        """Get IaC code example"""
        examples = {
            'encryption': '''
# Terraform - Enable S3 encryption
resource "aws_s3_bucket" "example" {
  bucket = "my-bucket"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}
            ''',
            'public-access': '''
# Terraform - Restrict security group
resource "aws_security_group" "example" {
  name = "restricted-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # Not 0.0.0.0/0
  }
}
            '''
        }
        return examples.get(category, '# Follow IaC security best practices')

    def _get_priority(self, severity: str) -> str:
        """Map severity to priority"""
        mapping = {
            'CRITICAL': 'P0',
            'HIGH': 'P1',
            'MEDIUM': 'P2',
            'LOW': 'P3'
        }
        return mapping.get(severity.upper(), 'P2')

    def save_remediation_plan(self, output_file: str):
        """Save remediation plan to file"""
        plan = {
            'generated_at': Path(self.scan_dir / 'policy-results.json').stat().st_mtime if (self.scan_dir / 'policy-results.json').exists() else 0,
            'total_issues': len(self.remediations),
            'by_severity': self._group_by_severity(),
            'by_type': self._group_by_type(),
            'remediations': self.remediations
        }

        with open(output_file, 'w') as f:
            json.dump(plan, f, indent=2)

        print(f"✅ Remediation plan generated: {output_file}")
        print(f"   Total issues: {len(self.remediations)}")

    def _group_by_severity(self) -> Dict:
        """Group remediations by severity"""
        groups = defaultdict(int)
        for rem in self.remediations:
            groups[rem.get('severity', 'MEDIUM')] += 1
        return dict(groups)

    def _group_by_type(self) -> Dict:
        """Group remediations by type"""
        groups = defaultdict(int)
        for rem in self.remediations:
            groups[rem.get('type', 'unknown')] += 1
        return dict(groups)


def main():
    parser = argparse.ArgumentParser(description='Generate auto-remediation suggestions')
    parser.add_argument('--scan-dir', required=True, help='Directory containing scan results')
    parser.add_argument('--output', default='remediation-plan.json', help='Output file')

    args = parser.parse_args()

    engine = RemediationEngine(args.scan_dir)
    engine.load_findings()
    engine.generate_remediations()
    engine.save_remediation_plan(args.output)


if __name__ == '__main__':
    main()
