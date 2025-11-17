# 🛡️ Complete DevSecOps CI/CD Pipeline

A production-ready DevSecOps pipeline that integrates security at every stage of the software development lifecycle. This pipeline combines automated security scanning, policy enforcement, SBOM generation, and comprehensive reporting to ensure secure software delivery.

![DevSecOps Pipeline](docs/diagrams/devsecops-pipeline.png)

## 🌟 Features

### 🔒 Security Scanning
- **Secret Detection**: Gitleaks, TruffleHog
- **Dependency Scanning**: Safety, npm audit, pip-audit, OWASP Dependency-Check
- **SAST**: Semgrep, Bandit, ESLint Security
- **Container Scanning**: Trivy, Grype
- **IaC Security**: Checkov, tfsec, KICS, Terrascan
- **DAST**: OWASP ZAP, Nuclei

### 🚦 Policy Enforcement & Gates
- Zero critical vulnerabilities policy
- Configurable severity thresholds
- Automated deployment blocking
- Security compliance validation
- Custom policy rules support

### 📊 Reporting & Visualization
- HTML/JSON/Markdown security reports
- Real-time security dashboards
- Trend analysis and metrics
- Vulnerability severity breakdown
- Pass/fail history tracking

### 🤖 Automation
- Auto-remediation suggestions
- Automatic ticket creation (GitHub Issues, Jira)
- Slack/Email notifications
- SBOM generation (CycloneDX format)
- Security metrics collection

### 🔄 CI/CD Integration
- GitHub Actions workflows
- GitLab CI pipelines
- Reusable composite actions
- Multi-stage security gates
- Parallel scan execution

## 📋 Table of Contents

- [Quick Start](#-quick-start)
- [Architecture](#-architecture)
- [Pipeline Stages](#-pipeline-stages)
- [Configuration](#-configuration)
- [Security Tools](#-security-tools)
- [Example Applications](#-example-applications)
- [Infrastructure as Code](#-infrastructure-as-code)
- [Local Development](#-local-development)
- [Security Policy](#-security-policy)
- [Troubleshooting](#-troubleshooting)
- [Contributing](#-contributing)
- [License](#-license)

## 🚀 Quick Start

### Prerequisites

- GitHub/GitLab account
- Docker installed
- Python 3.11+ (for local scripts)
- Node.js 20+ (for frontend scanning)

### 1. Fork and Clone

```bash
git clone https://github.com/YOUR_USERNAME/Full-DevSecOps-Pipeline.git
cd Full-DevSecOps-Pipeline
```

### 2. Configure Secrets

Add the following secrets to your GitHub repository (Settings → Secrets):

```bash
# Required
GITHUB_TOKEN          # Automatically provided

# Optional (for enhanced features)
SNYK_TOKEN           # Snyk API token
SONAR_TOKEN          # SonarQube token
SONAR_HOST_URL       # SonarQube server URL
SLACK_WEBHOOK_URL    # Slack webhook for notifications
JIRA_URL             # Jira server URL
JIRA_USER            # Jira username
JIRA_TOKEN           # Jira API token
DASHBOARD_API_URL    # Security dashboard API
DASHBOARD_API_KEY    # Dashboard API key
```

### 3. Enable GitHub Actions

The pipeline automatically runs on:
- Push to `main`, `develop`, or `release/**` branches
- Pull requests to `main` or `develop`
- Manual workflow dispatch

### 4. Run Your First Scan

```bash
# Trigger the pipeline
git commit --allow-empty -m "Trigger security scan"
git push origin main
```

### 5. View Results

- Navigate to **Actions** tab in GitHub
- Click on the latest workflow run
- Review security reports in **Artifacts**

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Source Code Repository                    │
└──────────────────────┬──────────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────────┐
│                   CI/CD Pipeline Trigger                     │
│             (GitHub Actions / GitLab CI)                     │
└──────────────────────┬──────────────────────────────────────┘
                       │
          ┌────────────┴────────────┐
          ▼                         ▼
┌──────────────────┐      ┌──────────────────┐
│  Code Checkout   │      │  Version Control │
└────────┬─────────┘      └─────────┬────────┘
         │                          │
         └──────────┬───────────────┘
                    ▼
         ┌────────────────────┐
         │  Secret Detection  │
         │  • Gitleaks        │
         │  • TruffleHog      │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │ Dependency Scan    │
         │  • Safety          │
         │  • npm audit       │
         │  • OWASP DC        │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │   SAST Analysis    │
         │  • Semgrep         │
         │  • Bandit          │
         │  • ESLint          │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │  Build Container   │
         │    Image           │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │ Container Scan     │
         │  • Trivy           │
         │  • Grype           │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │   IaC Security     │
         │  • Checkov         │
         │  • tfsec           │
         │  • KICS            │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │   SBOM Generation  │
         │  • CycloneDX       │
         └─────────┬──────────┘
                   │
                   ▼
         ┌────────────────────┐
         │  Policy Gate       │
         │  • Enforcement     │
         │  • Validation      │
         └─────────┬──────────┘
                   │
         ┌─────────┴──────────┐
         │                    │
         ▼                    ▼
   ┌─────────┐        ┌─────────────┐
   │  PASS   │        │    FAIL     │
   └────┬────┘        └──────┬──────┘
        │                    │
        │                    ▼
        │            ┌───────────────┐
        │            │ Notifications │
        │            │ • Slack       │
        │            │ • Email       │
        │            │ • Tickets     │
        │            └───────────────┘
        │
        ▼
┌────────────────┐
│  DAST Scan     │
│  • OWASP ZAP   │
│  • Nuclei      │
└────────┬───────┘
         │
         ▼
┌────────────────┐
│    Deploy      │
│  • Staging     │
│  • Production  │
└────────┬───────┘
         │
         ▼
┌────────────────┐
│   Dashboard    │
│  • Metrics     │
│  • Trends      │
│  • Reports     │
└────────────────┘
```

## 🔄 Pipeline Stages

### Stage 1: Code Checkout
- Full repository clone
- Dependency caching
- Version generation

### Stage 2: Secret Detection
- **Gitleaks**: Scans git history for secrets
- **TruffleHog**: Verifies leaked credentials
- **Policy**: Fail on any detected secrets

### Stage 3: Dependency Scanning
- **Python**: Safety, pip-audit
- **Node.js**: npm audit, Snyk
- **Multi-language**: OWASP Dependency-Check
- **Policy**: Max 0 critical, 5 high vulnerabilities

### Stage 4: SAST (Static Application Security Testing)
- **Semgrep**: Multi-language security rules
- **Bandit**: Python security linter
- **ESLint**: JavaScript/TypeScript security
- **SonarQube**: Code quality and security
- **Integrations**: Results uploaded to GitHub Security

### Stage 5: Container Build
- Multi-stage Docker builds
- Build caching for performance
- Image tagging and metadata

### Stage 6: Container Scanning
- **Trivy**: Comprehensive vulnerability scanning
- **Grype**: Package vulnerability detection
- **Policy**: Zero critical container vulnerabilities

### Stage 7: IaC Security
- **Checkov**: Infrastructure security scanning
- **tfsec**: Terraform security analysis
- **KICS**: Kubernetes security checks
- **Terrascan**: Multi-cloud IaC scanning

### Stage 8: SBOM Generation
- CycloneDX format
- Component inventory
- License tracking
- Vulnerability mapping

### Stage 9: Security Policy Gate
- Aggregate all scan results
- Enforce security policies
- Generate comprehensive reports
- **Decision**: Pass or block deployment

### Stage 10: Auto-Remediation
- Generate fix suggestions
- Create GitHub Issues/Jira tickets
- Prioritize by severity
- Include code examples

### Stage 11: Notifications
- **Slack**: Rich formatted messages
- **Email**: HTML reports with attachments
- **Status**: Success/failure indicators

### Stage 12: DAST (Dynamic Application Security Testing)
- **OWASP ZAP**: Web application scanning
- **Nuclei**: Template-based testing
- **Runs**: Only on successful gate passage

### Stage 13: Deployment
- Environment-based deployment
- Manual approval gates
- Kubernetes/Cloud deployment
- Post-deployment verification

### Stage 14: Metrics Storage
- Store security scores
- Track vulnerability trends
- Historical data for dashboard
- API integration

## ⚙️ Configuration

### Security Policy (`security-tools/config/security-policy.yml`)

```yaml
vulnerability_policy:
  max_critical: 0
  max_high: 0
  max_medium: 10
  max_low: 50

secrets_policy:
  fail_on_secrets: true

container_policy:
  max_critical_vulns: 0
  require_non_root_user: true
  require_read_only_root_fs: true

iac_policy:
  terraform:
    require_encryption_at_rest: true
    disallow_public_access: true
  kubernetes:
    disallow_privileged_containers: true
    require_resource_limits: true
```

### Tool Configurations

All security tools have dedicated configuration files in `security-tools/config/`:
- `bandit.yml` - Python security linting rules
- `semgrep.yml` - SAST rules for multiple languages
- `eslintrc.security.js` - JavaScript/TypeScript security rules
- `checkov.yml` - IaC security policies
- `kics.json` - Kubernetes security checks

## 🛠️ Security Tools

| Tool | Purpose | Severity Levels | Output Format |
|------|---------|----------------|---------------|
| Gitleaks | Secret Detection | CRITICAL | JSON |
| TruffleHog | Secret Verification | CRITICAL/HIGH | JSON |
| Safety | Python Dependencies | ALL | JSON |
| npm audit | Node.js Dependencies | ALL | JSON |
| Bandit | Python SAST | ALL | JSON |
| Semgrep | Multi-language SAST | ALL | JSON/SARIF |
| ESLint | JavaScript SAST | ALL | JSON |
| Trivy | Container Scanning | ALL | JSON |
| Grype | Container Scanning | ALL | JSON |
| Checkov | IaC Security | ALL | JSON |
| tfsec | Terraform Security | ALL | JSON |
| KICS | Kubernetes Security | ALL | JSON/SARIF |
| OWASP ZAP | DAST | ALL | HTML/JSON |

## 📦 Example Applications

### API Service (Python FastAPI)
```bash
cd examples/api-service
pip install -r requirements.txt
python main.py
```

Features:
- ✅ Secure password hashing (PBKDF2)
- ✅ JWT authentication
- ✅ Input validation (Pydantic)
- ✅ SQL injection prevention
- ✅ Security headers
- ✅ CORS configuration
- ✅ Non-root container user

### Frontend App (React)
```bash
cd examples/frontend-app
npm install
npm run dev
```

Features:
- ✅ XSS prevention (DOMPurify)
- ✅ Content Security Policy
- ✅ Secure HTTP headers
- ✅ HTTPS enforcement
- ✅ Dependency scanning

### Worker Service (Python)
```bash
cd examples/worker-service
python worker.py
```

Features:
- ✅ Input sanitization
- ✅ Secure configuration
- ✅ Graceful shutdown
- ✅ Error handling
- ✅ Logging and monitoring

## 🏗️ Infrastructure as Code

### Terraform (AWS)
```bash
cd examples/infrastructure/terraform
terraform init
terraform plan
terraform apply
```

Security Features:
- ✅ VPC with flow logs
- ✅ Private subnets only
- ✅ Security groups (no 0.0.0.0/0 SSH/RDP)
- ✅ S3 encryption and versioning
- ✅ RDS encryption at rest
- ✅ KMS key rotation
- ✅ CloudWatch logging

### Kubernetes
```bash
cd examples/infrastructure/kubernetes
kubectl apply -f deployment.yaml
```

Security Features:
- ✅ Non-root containers
- ✅ Read-only root filesystem
- ✅ Security contexts
- ✅ Network policies
- ✅ Resource limits
- ✅ Pod security policies
- ✅ Secret management

## 💻 Local Development

### Run Security Scans Locally

```bash
# Install security tools
pip install bandit safety semgrep
npm install -g eslint eslint-plugin-security

# Run scans
python security-tools/scripts/policy-enforcement.py \
  --scan-dir ./scan-results \
  --policy-config security-tools/config/security-policy.yml

# Generate reports
python security-tools/scripts/report-aggregator.py \
  --scan-dir ./scan-results \
  --output security-report.html \
  --format html
```

### Docker Scanning Toolbox

```bash
cd security-tools/docker/scanner-toolbox
docker build -t security-scanner .
docker run -v $(pwd):/code security-scanner
```

## 📊 Security Dashboard

The security dashboard provides real-time visibility into:
- Security score trends
- Vulnerability breakdown by severity
- Top vulnerable components
- Compliance status
- Pipeline pass/fail history
- SBOM management

## 🔐 Security Policy

### Vulnerability Thresholds
- **Critical**: 0 allowed
- **High**: 0 allowed (configurable)
- **Medium**: 10 allowed
- **Low**: 50 allowed

### Secret Detection
- **Policy**: Fail on ANY detected secret
- **Exceptions**: Must be documented and approved

### Container Security
- **Base Images**: Use official, minimal images
- **User**: Must run as non-root
- **Filesystem**: Read-only where possible
- **Capabilities**: Drop all, add only required

### IaC Requirements
- **Encryption**: At-rest and in-transit required
- **Access**: No public access by default
- **Logging**: All resources must have logging enabled
- **Backup**: Critical data must have backups

## 🐛 Troubleshooting

### Pipeline Failures

**Secret Detection Failed**
```bash
# Review findings
cat scan-results/secret-scan-results/gitleaks-report.json

# Remove secrets and rotate credentials
# Add to .gitignore
# Use environment variables or secret managers
```

**Dependency Vulnerabilities**
```bash
# Update dependencies
pip install --upgrade package-name
npm update package-name

# If no fix available, add exemption with justification
```

**SAST Findings**
```bash
# Review auto-remediation suggestions
cat remediation-plan.json

# Apply suggested fixes
# Run local scans to verify
```

### Common Issues

1. **Pipeline timeout**: Increase `timeout-minutes` in workflow
2. **Out of memory**: Reduce parallel scans or increase runner size
3. **False positives**: Add to exemptions in policy configuration
4. **Tool not found**: Check tool installation in CI environment

## 📈 Metrics and KPIs

- **Security Score**: 0-100 based on findings
- **Mean Time to Remediate (MTTR)**: Average fix time
- **Vulnerability Density**: Vulns per 1000 LOC
- **Policy Compliance Rate**: % of passing builds
- **Secret Leakage Rate**: Secrets detected over time

## 🤝 Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for details.

### Areas for Contribution
- Additional security tool integrations
- Dashboard improvements
- Documentation enhancements
- Bug fixes and optimizations
- Example applications in other languages

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- OWASP for security guidelines and tools
- All open-source security tool maintainers
- DevSecOps community for best practices

## 📞 Support

- **Documentation**: [docs/](docs/)
- **Issues**: [GitHub Issues](https://github.com/YOUR_REPO/issues)
- **Discussions**: [GitHub Discussions](https://github.com/YOUR_REPO/discussions)

---

**⚡ Built with security in mind. Scan early, scan often, deploy safely.**

🛡️ **Security is everyone's responsibility**
