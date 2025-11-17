#!/usr/bin/env python3
"""
SBOM (Software Bill of Materials) Generator
Generates CycloneDX format SBOMs from various sources
"""

import argparse
import json
import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any


class SBOMGenerator:
    def __init__(self, project_name: str, project_version: str):
        self.project_name = project_name
        self.project_version = project_version
        self.components = []

    def add_from_requirements(self, requirements_file: str):
        """Add components from Python requirements.txt"""
        try:
            with open(requirements_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        self._parse_requirement(line)
        except FileNotFoundError:
            print(f"⚠️  Requirements file not found: {requirements_file}")

    def _parse_requirement(self, requirement: str):
        """Parse a pip requirement line"""
        # Simple parsing - handle: package==version, package>=version, etc.
        for op in ['==', '>=', '<=', '~=', '!=']:
            if op in requirement:
                parts = requirement.split(op)
                package = parts[0].strip()
                version = parts[1].strip() if len(parts) > 1 else 'latest'
                self.components.append(self._create_component(package, version, 'pypi'))
                return

        # No version specified
        self.components.append(self._create_component(requirement.strip(), 'latest', 'pypi'))

    def add_from_package_json(self, package_json_file: str):
        """Add components from Node.js package.json"""
        try:
            with open(package_json_file, 'r') as f:
                data = json.load(f)

            dependencies = data.get('dependencies', {})
            for package, version in dependencies.items():
                self.components.append(self._create_component(package, version.lstrip('^~'), 'npm'))

            dev_dependencies = data.get('devDependencies', {})
            for package, version in dev_dependencies.items():
                self.components.append(self._create_component(
                    package, version.lstrip('^~'), 'npm', scope='optional'
                ))

        except FileNotFoundError:
            print(f"⚠️  package.json not found: {package_json_file}")
        except json.JSONDecodeError as e:
            print(f"⚠️  Error parsing package.json: {e}")

    def add_from_go_mod(self, go_mod_file: str):
        """Add components from Go go.mod"""
        try:
            with open(go_mod_file, 'r') as f:
                in_require = False
                for line in f:
                    line = line.strip()
                    if line.startswith('require'):
                        in_require = True
                        continue
                    if in_require and line == ')':
                        in_require = False
                        continue
                    if in_require and line:
                        parts = line.split()
                        if len(parts) >= 2:
                            package = parts[0]
                            version = parts[1]
                            self.components.append(self._create_component(package, version, 'golang'))
        except FileNotFoundError:
            print(f"⚠️  go.mod not found: {go_mod_file}")

    def _create_component(self, name: str, version: str, purl_type: str, scope: str = 'required') -> Dict:
        """Create a CycloneDX component"""
        component_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{purl_type}:{name}:{version}"))

        return {
            "type": "library",
            "bom-ref": component_uuid,
            "name": name,
            "version": version,
            "scope": scope,
            "purl": f"pkg:{purl_type}/{name}@{version}",
            "licenses": [],
            "hashes": []
        }

    def add_container_image_info(self, image_name: str, image_digest: str):
        """Add container image as a component"""
        self.components.append({
            "type": "container",
            "bom-ref": str(uuid.uuid4()),
            "name": image_name,
            "version": image_digest[:12] if image_digest else "latest",
            "scope": "required",
            "purl": f"pkg:docker/{image_name}@{image_digest}"
        })

    def generate_cyclonedx(self, output_file: str, spec_version: str = "1.4"):
        """Generate CycloneDX SBOM"""
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": spec_version,
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "tools": [
                    {
                        "vendor": "DevSecOps Pipeline",
                        "name": "sbom-generator",
                        "version": "1.0.0"
                    }
                ],
                "component": {
                    "type": "application",
                    "bom-ref": str(uuid.uuid4()),
                    "name": self.project_name,
                    "version": self.project_version,
                }
            },
            "components": self.components,
            "dependencies": []
        }

        with open(output_file, 'w') as f:
            json.dump(sbom, f, indent=2)

        print(f"✅ CycloneDX SBOM generated: {output_file}")
        print(f"   Total components: {len(self.components)}")

        return sbom

    def generate_spdx(self, output_file: str):
        """Generate SPDX SBOM (future enhancement)"""
        print("⚠️  SPDX format not yet implemented")


def main():
    parser = argparse.ArgumentParser(description='Generate SBOM in CycloneDX format')
    parser.add_argument('--project-name', default='DevSecOps-Pipeline', help='Project name')
    parser.add_argument('--project-version', default='1.0.0', help='Project version')
    parser.add_argument('--requirements', nargs='*', help='Python requirements.txt files')
    parser.add_argument('--package-json', nargs='*', help='Node.js package.json files')
    parser.add_argument('--go-mod', nargs='*', help='Go go.mod files')
    parser.add_argument('--image-name', help='Container image name')
    parser.add_argument('--image-digest', help='Container image digest')
    parser.add_argument('--output', default='sbom-cyclonedx.json', help='Output file')
    parser.add_argument('--format', choices=['cyclonedx', 'spdx'], default='cyclonedx', help='SBOM format')

    args = parser.parse_args()

    generator = SBOMGenerator(args.project_name, args.project_version)

    # Add Python dependencies
    if args.requirements:
        for req_file in args.requirements:
            generator.add_from_requirements(req_file)

    # Add Node.js dependencies
    if args.package_json:
        for pkg_file in args.package_json:
            generator.add_from_package_json(pkg_file)

    # Add Go dependencies
    if args.go_mod:
        for mod_file in args.go_mod:
            generator.add_from_go_mod(mod_file)

    # Add container image
    if args.image_name:
        generator.add_container_image_info(args.image_name, args.image_digest or '')

    # Auto-discover dependency files
    if not any([args.requirements, args.package_json, args.go_mod]):
        print("🔍 Auto-discovering dependency files...")
        for req_file in Path('.').rglob('requirements*.txt'):
            print(f"   Found: {req_file}")
            generator.add_from_requirements(str(req_file))
        for pkg_file in Path('.').rglob('package.json'):
            if 'node_modules' not in str(pkg_file):
                print(f"   Found: {pkg_file}")
                generator.add_from_package_json(str(pkg_file))
        for mod_file in Path('.').rglob('go.mod'):
            print(f"   Found: {mod_file}")
            generator.add_from_go_mod(str(mod_file))

    # Generate SBOM
    if args.format == 'cyclonedx':
        generator.generate_cyclonedx(args.output)
    elif args.format == 'spdx':
        generator.generate_spdx(args.output)


if __name__ == '__main__':
    main()
