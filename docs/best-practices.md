# DevSecOps Best Practices

## Security Scanning Best Practices

### 1. Secret Detection

**DO:**
- ✅ Scan on every commit and PR
- ✅ Fail the build immediately on secrets found
- ✅ Scan entire git history
- ✅ Use multiple tools (Gitleaks + TruffleHog)
- ✅ Configure custom regex patterns for your secrets

**DON'T:**
- ❌ Skip secret scanning "just this once"
- ❌ Commit secrets even temporarily
- ❌ Store API keys in code or config files
- ❌ Use fake/example secrets that look real

**Example - Using Environment Variables:**
```python
# BAD
api_key = "sk-1234567890abcdef"

# GOOD
import os
api_key = os.environ.get('API_KEY')
if not api_key:
    raise ValueError("API_KEY environment variable not set")
```

### 2. Dependency Scanning

**DO:**
- ✅ Scan all dependency files (requirements.txt, package.json, go.mod)
- ✅ Pin dependency versions
- ✅ Update dependencies regularly (monthly minimum)
- ✅ Review changelogs before updating
- ✅ Test thoroughly after updates

**DON'T:**
- ❌ Use wildcard versions (`*` or `latest`)
- ❌ Ignore low severity vulnerabilities
- ❌ Skip transitive dependencies
- ❌ Disable security updates

**Example - requirements.txt:**
```
# BAD
flask==*
requests>=2.0

# GOOD
flask==3.0.0
requests==2.31.0
```

### 3. SAST (Static Analysis)

**DO:**
- ✅ Run SAST early in development
- ✅ Integrate with IDE for real-time feedback
- ✅ Fix issues before they reach production
- ✅ Use language-specific tools
- ✅ Customize rules for your codebase

**DON'T:**
- ❌ Ignore SAST findings as false positives without investigation
- ❌ Disable rules without documentation
- ❌ Run only on main branch
- ❌ Skip security code reviews

**Example - SQL Injection Prevention:**
```python
# BAD
query = f"SELECT * FROM users WHERE username = '{user_input}'"
cursor.execute(query)

# GOOD
query = "SELECT * FROM users WHERE username = %s"
cursor.execute(query, (user_input,))
```

### 4. Container Security

**DO:**
- ✅ Use minimal base images (alpine, distroless)
- ✅ Run as non-root user
- ✅ Use multi-stage builds
- ✅ Scan images before pushing
- ✅ Sign and verify images
- ✅ Keep base images updated

**DON'T:**
- ❌ Use `latest` tag in production
- ❌ Run as root user
- ❌ Include unnecessary tools in runtime image
- ❌ Store secrets in images
- ❌ Use outdated base images

**Example Dockerfile:**
```dockerfile
# Multi-stage build
FROM python:3.11-slim AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --user -r requirements.txt

# Runtime image
FROM python:3.11-slim
# Create non-root user
RUN useradd -m -u 1000 appuser
WORKDIR /app
COPY --from=builder /root/.local /home/appuser/.local
COPY . .
# Run as non-root
USER appuser
ENV PATH=/home/appuser/.local/bin:$PATH
CMD ["python", "app.py"]
```

### 5. IaC Security

**DO:**
- ✅ Scan IaC before applying
- ✅ Enable encryption for all data stores
- ✅ Use private subnets for databases
- ✅ Implement least privilege access
- ✅ Enable logging and monitoring
- ✅ Use security groups/network policies

**DON'T:**
- ❌ Allow public access to databases
- ❌ Use 0.0.0.0/0 for SSH/RDP
- ❌ Disable encryption to save costs
- ❌ Hardcode credentials in IaC
- ❌ Skip security group rules

**Example Terraform:**
```hcl
# BAD
resource "aws_security_group" "bad" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # ❌ Open to internet
  }
}

# GOOD
resource "aws_security_group" "good" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]  # ✅ Private network only
  }
}

# Enable S3 encryption
resource "aws_s3_bucket_server_side_encryption_configuration" "good" {
  bucket = aws_s3_bucket.bucket.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}
```

## Pipeline Best Practices

### 1. Performance Optimization

**Parallel Execution:**
```yaml
# Run independent scans in parallel
jobs:
  scan-secrets:
    runs-on: ubuntu-latest
  scan-dependencies:
    runs-on: ubuntu-latest
  scan-sast:
    runs-on: ubuntu-latest
```

**Caching:**
```yaml
- uses: actions/cache@v3
  with:
    path: |
      ~/.cache/pip
      ~/.npm
    key: ${{ runner.os }}-${{ hashFiles('**/requirements.txt') }}
```

### 2. Security Gates

**Implement Progressive Gates:**
1. **Pre-commit**: Local scans (secrets, linting)
2. **PR**: Full SAST + dependency scans
3. **Merge**: Container + IaC scans
4. **Deploy**: DAST + compliance checks

### 3. False Positive Management

**Process for Handling False Positives:**
1. Verify it's truly a false positive
2. Document why it's false
3. Add to exclusion list with comment
4. Review exclusions quarterly
5. Report to tool vendor

### 4. Remediation Workflow

**Priority-Based Remediation:**
- **P0 (Critical)**: Fix within 24 hours
- **P1 (High)**: Fix within 7 days
- **P2 (Medium)**: Fix within 30 days
- **P3 (Low)**: Fix within 90 days

## Development Best Practices

### 1. Secure Coding

**Input Validation:**
```python
from pydantic import BaseModel, EmailStr, Field

class User(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=100)
    age: int = Field(..., ge=0, le=150)
```

**Output Encoding:**
```javascript
// Use textContent instead of innerHTML
element.textContent = userInput;  // Safe
// element.innerHTML = userInput; // Unsafe - XSS risk
```

**Authentication:**
```python
# Use secure password hashing
import hashlib
import secrets

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256',
                                    password.encode('utf-8'),
                                    salt.encode('utf-8'),
                                    100000)
    return f"{salt}:{pwd_hash.hex()}"
```

### 2. Security Headers

**HTTP Security Headers:**
```python
# FastAPI example
@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response
```

### 3. Error Handling

**Don't Leak Information:**
```python
# BAD
try:
    db.query(sql)
except Exception as e:
    return {"error": str(e)}  # ❌ Leaks stack trace

# GOOD
try:
    db.query(sql)
except Exception as e:
    logger.error(f"Database error: {e}", exc_info=True)
    return {"error": "Internal server error"}  # ✅ Generic message
```

### 4. Logging

**Log Security Events:**
```python
# Log authentication attempts
logger.info(f"Login attempt for user: {email}")
if not valid_password:
    logger.warning(f"Failed login for user: {email}")

# Don't log sensitive data
logger.info(f"User {user_id} authenticated")  # ✅
# logger.info(f"Password: {password}")  # ❌ Never!
```

## Team Practices

### 1. Security Training

- Monthly security awareness sessions
- Quarterly secure coding workshops
- Annual security certification (for engineers)
- New hire security onboarding

### 2. Security Champions

- Designate security champions in each team
- Monthly security champion meetings
- Share security knowledge across teams
- Review security findings as a group

### 3. Incident Response

**Security Incident Workflow:**
1. Detect (automated alerts)
2. Assess severity
3. Contain the threat
4. Investigate root cause
5. Remediate
6. Document lessons learned
7. Update security controls

### 4. Continuous Improvement

**Security Metrics to Track:**
- Mean Time To Detect (MTTD)
- Mean Time To Remediate (MTTR)
- Vulnerability density
- Security score trends
- False positive rate

**Review Cadence:**
- Daily: New critical findings
- Weekly: Security scan results
- Monthly: Security metrics review
- Quarterly: Policy and tool updates
- Annually: Comprehensive security audit

## Compliance Best Practices

### 1. Data Protection

- Encrypt data at rest and in transit
- Implement data retention policies
- Regular backup and restore testing
- Data classification (public, internal, confidential)

### 2. Access Control

- Multi-factor authentication (MFA)
- Principle of least privilege
- Regular access reviews
- Automatic access revocation on termination

### 3. Audit Trail

- Log all security-relevant events
- Immutable audit logs
- Regular log review
- Compliance reporting

## Tool-Specific Tips

### Semgrep
- Start with `p/security-audit` ruleset
- Create custom rules for your stack
- Integrate with pre-commit hooks

### Trivy
- Scan both OS packages and language dependencies
- Use `.trivyignore` sparingly
- Enable secret scanning in Trivy

### Checkov
- Use custom policies for org-specific rules
- Integrate with Terraform Cloud/Enterprise
- Leverage Bridgecrew platform for advanced features

## Conclusion

Security is a journey, not a destination. These best practices should be:
- **Reviewed** regularly
- **Updated** as threats evolve
- **Shared** across the organization
- **Automated** wherever possible
- **Measured** for effectiveness

Remember: **Every developer is a security engineer.**
