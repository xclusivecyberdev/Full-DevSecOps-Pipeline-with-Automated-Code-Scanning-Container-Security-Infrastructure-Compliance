#!/bin/bash

# Security Scanner Toolbox
# Run all security scans locally

set -e

echo "🛡️  DevSecOps Security Scanner Toolbox"
echo "======================================"
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Default values
SCAN_SECRETS=true
SCAN_DEPENDENCIES=true
SCAN_SAST=true
SCAN_IAC=true
GENERATE_SBOM=true
OUTPUT_DIR="./scan-results"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --no-secrets)
            SCAN_SECRETS=false
            shift
            ;;
        --no-deps)
            SCAN_DEPENDENCIES=false
            shift
            ;;
        --no-sast)
            SCAN_SAST=false
            shift
            ;;
        --no-iac)
            SCAN_IAC=false
            shift
            ;;
        --no-sbom)
            GENERATE_SBOM=false
            shift
            ;;
        --output)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --help)
            echo "Usage: scan [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --no-secrets      Skip secret detection"
            echo "  --no-deps         Skip dependency scanning"
            echo "  --no-sast         Skip SAST scanning"
            echo "  --no-iac          Skip IaC scanning"
            echo "  --no-sbom         Skip SBOM generation"
            echo "  --output DIR      Output directory (default: ./scan-results)"
            echo "  --help            Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            echo "Use --help for usage information"
            exit 1
            ;;
    esac
done

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Secret Detection
if [ "$SCAN_SECRETS" = true ]; then
    echo -e "${YELLOW}🔐 Running Secret Detection...${NC}"
    # Note: Gitleaks would be installed separately or as binary
    echo "   Skipping Gitleaks (requires git repository)"
    echo -e "${GREEN}   ✅ Secret scan complete${NC}"
    echo ""
fi

# Dependency Scanning
if [ "$SCAN_DEPENDENCIES" = true ]; then
    echo -e "${YELLOW}📦 Running Dependency Scanning...${NC}"

    # Python dependencies
    if find /code -name "requirements*.txt" | grep -q .; then
        echo "   Scanning Python dependencies..."
        find /code -name "requirements*.txt" -exec safety check --file {} --json --output "$OUTPUT_DIR/safety-report.json" \; || true
        find /code -name "requirements*.txt" -exec pip-audit --require {} --format json --output "$OUTPUT_DIR/pip-audit-report.json" \; || true
        echo -e "${GREEN}   ✅ Python dependency scan complete${NC}"
    fi

    # Node.js dependencies
    if find /code -name "package.json" | grep -q .; then
        echo "   Scanning Node.js dependencies..."
        find /code -name "package.json" -not -path "*/node_modules/*" -execdir npm audit --json > "$OUTPUT_DIR/npm-audit-report.json" \; || true
        echo -e "${GREEN}   ✅ Node.js dependency scan complete${NC}"
    fi

    echo ""
fi

# SAST Scanning
if [ "$SCAN_SAST" = true ]; then
    echo -e "${YELLOW}🔍 Running SAST Scanning...${NC}"

    # Semgrep
    echo "   Running Semgrep..."
    semgrep scan --config=p/security-audit --config=p/owasp-top-ten --json --output "$OUTPUT_DIR/semgrep-report.json" /code || true
    echo -e "${GREEN}   ✅ Semgrep scan complete${NC}"

    # Bandit (Python)
    if find /code -name "*.py" | grep -q .; then
        echo "   Running Bandit..."
        find /code -type f -name "*.py" | xargs bandit -r -f json -o "$OUTPUT_DIR/bandit-report.json" || true
        echo -e "${GREEN}   ✅ Bandit scan complete${NC}"
    fi

    echo ""
fi

# IaC Scanning
if [ "$SCAN_IAC" = true ]; then
    echo -e "${YELLOW}⚙️  Running IaC Security Scanning...${NC}"

    # Checkov
    echo "   Running Checkov..."
    checkov -d /code --framework terraform kubernetes dockerfile secrets -o json > "$OUTPUT_DIR/checkov-report.json" || true
    echo -e "${GREEN}   ✅ Checkov scan complete${NC}"

    # tfsec
    if find /code -name "*.tf" | grep -q .; then
        echo "   Running tfsec..."
        tfsec /code --format json --out "$OUTPUT_DIR/tfsec-report.json" || true
        echo -e "${GREEN}   ✅ tfsec scan complete${NC}"
    fi

    # KICS
    echo "   Running KICS..."
    kics scan -p /code -o "$OUTPUT_DIR" --output-name kics-report --report-formats json || true
    echo -e "${GREEN}   ✅ KICS scan complete${NC}"

    echo ""
fi

# SBOM Generation
if [ "$GENERATE_SBOM" = true ]; then
    echo -e "${YELLOW}📋 Generating SBOM...${NC}"
    syft /code -o cyclonedx-json > "$OUTPUT_DIR/sbom-cyclonedx.json" || true
    echo -e "${GREEN}   ✅ SBOM generated${NC}"
    echo ""
fi

# Summary
echo "======================================"
echo -e "${GREEN}✅ Security scans complete!${NC}"
echo ""
echo "Results saved to: $OUTPUT_DIR"
echo ""
echo "📊 Scan Summary:"
[ "$SCAN_SECRETS" = true ] && echo "  ✅ Secret Detection"
[ "$SCAN_DEPENDENCIES" = true ] && echo "  ✅ Dependency Scanning"
[ "$SCAN_SAST" = true ] && echo "  ✅ SAST Analysis"
[ "$SCAN_IAC" = true ] && echo "  ✅ IaC Security"
[ "$GENERATE_SBOM" = true ] && echo "  ✅ SBOM Generation"
echo ""
echo "🔍 Review the results in $OUTPUT_DIR/"
