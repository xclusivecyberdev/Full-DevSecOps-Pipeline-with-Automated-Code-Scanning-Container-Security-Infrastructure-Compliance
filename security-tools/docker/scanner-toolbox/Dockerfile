# Security Scanner Toolbox
# All-in-one Docker image with security scanning tools

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install base dependencies
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    python3 \
    python3-pip \
    nodejs \
    npm \
    jq \
    ca-certificates \
    gnupg \
    && rm -rf /var/lib/apt/lists/*

# Install Python security tools
RUN pip3 install --no-cache-dir \
    bandit \
    safety \
    pip-audit \
    semgrep \
    checkov \
    pyyaml \
    jinja2 \
    requests

# Install Node.js security tools
RUN npm install -g \
    eslint \
    eslint-plugin-security \
    eslint-plugin-no-secrets \
    npm-audit

# Install Trivy
RUN wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor -o /usr/share/keyrings/trivy.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | tee /etc/apt/sources.list.d/trivy.list && \
    apt-get update && apt-get install -y trivy && \
    rm -rf /var/lib/apt/lists/*

# Install Grype
RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Install Syft (for SBOM)
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Install tfsec
RUN curl -sSL https://github.com/aquasecurity/tfsec/releases/latest/download/tfsec-linux-amd64 -o /usr/local/bin/tfsec && \
    chmod +x /usr/local/bin/tfsec

# Install KICS
RUN curl -sSL https://github.com/Checkmarx/kics/releases/latest/download/kics_$(uname -s | tr '[:upper:]' '[:lower:]')_amd64.tar.gz | tar -xz -C /usr/local/bin

# Create scanner script
COPY scan.sh /usr/local/bin/scan
RUN chmod +x /usr/local/bin/scan

WORKDIR /code

ENTRYPOINT ["/usr/local/bin/scan"]
CMD ["--help"]
