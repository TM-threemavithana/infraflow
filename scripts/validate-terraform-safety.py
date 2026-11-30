#!/usr/bin/env python3
"""
InfraFlow Structural Terraform Cloud-Free Safety Validator

Performs strict, per-file and per-run static structural validation of Terraform modules
and native test files before any `terraform test` invocation.
"""

import os
import sys
import re
import argparse
from pathlib import Path

KNOWN_CLOUD_PROVIDERS = {"aws", "azurerm", "google", "alicloud", "oci"}
ALLOWED_LOCAL_RESOURCE_PREFIXES = {"terraform_data", "null_resource", "local_", "random_", "time_"}

CLOUD_MODULE_MAPPINGS = {
    "examples/aws-reference-module": "aws",
    "examples/azure-reference-module": "azurerm",
    "examples/gcp-reference-module": "google",
}

CLOUD_FREE_MODULES = {
    "examples/cloud-free-module",
    "templates/consumer-repository/terraform",
}

class SafetyViolation(Exception):
    """Raised when a safety invariant or policy rule is violated."""
    pass

def check_credentials_isolation():
    """Verify no live cloud credentials are leaked into the environment."""
    suspicious_vars = [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "ARM_CLIENT_SECRET",
        "AZURE_CLIENT_SECRET",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CREDENTIALS",
    ]
    for var in suspicious_vars:
        val = os.environ.get(var)
        if val and len(val.strip()) > 0:
            raise SafetyViolation(
                f"Security Violation: Credential environment variable '{var}' is populated. "
                "Refusing execution to maintain cloud-free invariant."
            )

def find_all_test_files(module_dir: Path):
    """
    Find all test files that Terraform test could discover.
    Terraform test inspects the module root and the tests/ directory.
    """
    test_files = []
    # 1. Module root
    for item in module_dir.iterdir():
        if item.is_file():
            if item.suffix == ".json" and ".tftest" in item.name:
                raise SafetyViolation(
                    f"Unsupported test file format: '{item.relative_to(module_dir)}'. "
                    "JSON test files (.tftest.json) are rejected under platform safety policy. Use .tftest.hcl."
                )
            if item.name.endswith(".tftest.hcl"):
                test_files.append(item)

    # 2. tests/ directory
    tests_dir = module_dir / "tests"
    if tests_dir.exists() and tests_dir.is_dir():
        for root, _, files in os.walk(tests_dir):
            for file in files:
                p = Path(root) / file
                if p.suffix == ".json" and ".tftest" in file:
                    raise SafetyViolation(
                        f"Unsupported test file format: '{p.relative_to(module_dir)}'. "
                        "JSON test files (.tftest.json) are rejected under platform safety policy. Use .tftest.hcl."
                    )
                if file.endswith(".tftest.hcl"):
                    test_files.append(p)

    return sorted(test_files)

def parse_tftest_blocks(content: str):
    """
    Lightweight, robust block parser for .tftest.hcl files.
    Returns:
      - mock_providers: set of provider names declared via mock_provider "<name>"
      - real_provider_overrides: list of any override_provider or real provider blocks
      - runs: list of dicts with {name, command}
    """
    lines = content.splitlines()
    
    mock_providers = set()
    real_provider_overrides = []
    runs = []

    # Strip line comments (# and //)
    cleaned_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            cleaned_lines.append("")
        else:
            cleaned_lines.append(line)
    
    text = "\n".join(cleaned_lines)

    # 1. Find mock_provider blocks: mock_provider "provider_name" {
    mock_matches = re.finditer(r'\bmock_provider\s+"([^"]+)"\s*\{', text)
    for m in mock_matches:
        mock_providers.add(m.group(1))

    # 2. Find any override_provider or explicit real provider blocks (excluding mock_provider)
    override_matches = re.finditer(r'(?<!mock_)\b(override_provider|provider)\s+"([^"]+)"\s*\{', text)
    for m in override_matches:
        real_provider_overrides.append((m.group(1), m.group(2)))

    # 3. Find run blocks: run "name" { ... }
    run_header_re = re.compile(r'\brun\s+"([^"]+)"\s*\{')
    pos = 0
    while True:
        m = run_header_re.search(text, pos)
        if not m:
            break
        run_name = m.group(1)
        brace_start = m.end() - 1
        
        # Scan to find matching closing brace
        depth = 0
        end_pos = -1
        for idx in range(brace_start, len(text)):
            if text[idx] == '{':
                depth += 1
            elif text[idx] == '}':
                depth -= 1
                if depth == 0:
                    end_pos = idx
                    break
        
        if end_pos == -1:
            raise SafetyViolation(f"Unmatched braces in run block '{run_name}'")

        block_body = text[brace_start + 1:end_pos]
        
        # Look for command = ... inside this run block
        cmd_match = re.search(r'\bcommand\s*=\s*([a-zA-Z0-9_]+)', block_body)
        command_val = cmd_match.group(1) if cmd_match else None

        runs.append({
            "name": run_name,
            "command": command_val,
        })
        pos = end_pos + 1

    return mock_providers, real_provider_overrides, runs

def validate_cloud_module_file(file_path: Path, required_provider: str, module_dir: Path):
    """Validate a single test file in a cloud module."""
    rel_path = file_path.relative_to(module_dir)
    try:
        content = file_path.read_text(encoding="utf-8")
    except Exception as e:
        raise SafetyViolation(f"Could not read test file '{rel_path}': {e}")

    mock_providers, overrides, runs = parse_tftest_blocks(content)

    # 1. Independent mock_provider declaration
    if required_provider not in mock_providers:
        raise SafetyViolation(
            f"Per-File Safety Violation: Test file '{rel_path}' does not declare required "
            f"mock_provider \"{required_provider}\". All cloud test files must independently declare mocks."
        )

    # 2. Reject real provider overrides / aliases
    if overrides:
        for override_type, prov in overrides:
            raise SafetyViolation(
                f"Security Violation: Test file '{rel_path}' declares unsafe '{override_type} \"{prov}\"'. "
                "Real provider overrides and unapproved provider blocks are strictly prohibited."
            )

    # 3. Must have at least one run block
    if not runs:
        raise SafetyViolation(
            f"Validation Failure: Test file '{rel_path}' contains zero 'run' blocks."
        )

    # 4. Every run block must explicitly declare command = plan
    for r in runs:
        cmd = r["command"]
        if cmd is None:
            raise SafetyViolation(
                f"Per-Run Safety Violation: In '{rel_path}', run \"{r['name']}\" omits 'command'. "
                "Terraform defaults omitted command to 'apply'. Every run block must explicitly set 'command = plan'."
            )
        if cmd != "plan":
            raise SafetyViolation(
                f"Per-Run Safety Violation: In '{rel_path}', run \"{r['name']}\" specifies 'command = {cmd}'. "
                "Cloud modules must strictly use 'command = plan'."
            )

def validate_cloud_free_module_files(module_dir: Path):
    """
    Validate cloud-free module configuration files (*.tf).
    Verifies actual provider requirements, resource types, and execution behavior.
    """
    tf_files = list(module_dir.glob("*.tf"))
    if not tf_files:
        raise SafetyViolation(f"No .tf configuration files found in cloud-free module '{module_dir}'")

    for tf_file in tf_files:
        content = tf_file.read_text(encoding="utf-8")
        
        # Check provider blocks: provider "xyz" {
        for m in re.finditer(r'(?<!mock_)\bprovider\s+"([^"]+)"', content):
            prov = m.group(1).lower()
            if prov in KNOWN_CLOUD_PROVIDERS:
                raise SafetyViolation(
                    f"Cloud-Free Violation: '{tf_file.name}' declares cloud provider \"{prov}\". "
                    "Cloud-free modules must not declare cloud providers."
                )

        # Check required_providers block
        for m in re.finditer(r'source\s*=\s*"([^"]+)"', content):
            source = m.group(1).lower()
            for cloud in KNOWN_CLOUD_PROVIDERS:
                if f"/{cloud}" in source or source == cloud:
                    raise SafetyViolation(
                        f"Cloud-Free Violation: '{tf_file.name}' requires cloud provider source \"{source}\"."
                    )

        # Check resource types: resource "xyz_resource"
        for m in re.finditer(r'\bresource\s+"([^"]+)"\s+"([^"]+)"', content):
            rtype = m.group(1).lower()
            is_local = any(rtype == prefix or rtype.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not is_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation: '{tf_file.name}' declares non-local resource type \"{rtype}\". "
                    "Cloud-free modules are restricted to demonstrably local resources."
                )

def validate_module(module_path_str: str):
    """Main validation orchestration for a module directory."""
    check_credentials_isolation()
    
    module_dir = Path(module_path_str).resolve()
    if not module_dir.exists() or not module_dir.is_dir():
        raise SafetyViolation(f"Module directory does not exist: {module_path_str}")

    # Determine classification
    rel_path_str = ""
    for known in list(CLOUD_MODULE_MAPPINGS.keys()) + list(CLOUD_FREE_MODULES):
        if str(module_dir).replace("\\", "/").endswith(known):
            rel_path_str = known
            break

    if not rel_path_str:
        name = module_dir.name
        if "aws" in name:
            cloud_provider = "aws"
        elif "azure" in name:
            cloud_provider = "azurerm"
        elif "gcp" in name:
            cloud_provider = "google"
        else:
            cloud_provider = None
    else:
        cloud_provider = CLOUD_MODULE_MAPPINGS.get(rel_path_str)

    # 1. Discover all test files
    test_files = find_all_test_files(module_dir)
    if not test_files:
        raise SafetyViolation(f"Safety Violation: Zero test files (*.tftest.hcl) found in '{module_dir.name}'.")

    print(f"Discovered {len(test_files)} test file(s) in {module_dir.name}:")
    for tf in test_files:
        print(f"  - {tf.relative_to(module_dir)}")

    # 2. Validate test files
    if cloud_provider:
        print(f"Validating cloud module against required mock provider: '{cloud_provider}'...")
        for tf in test_files:
            validate_cloud_module_file(tf, cloud_provider, module_dir)
            print(f"  [PASS] {tf.relative_to(module_dir)} (valid mock_provider, explicit plan runs)")
    else:
        print("Validating cloud-free module (zero cloud providers / local resources only)...")
        validate_cloud_free_module_files(module_dir)
        for tf in test_files:
            content = tf.read_text(encoding="utf-8")
            for m in re.finditer(r'(?<!mock_)\bprovider\s+"([^"]+)"', content):
                if m.group(1).lower() in KNOWN_CLOUD_PROVIDERS:
                    raise SafetyViolation(f"Cloud-Free Violation in test file '{tf.name}': declared provider \"{m.group(1)}\"")
            print(f"  [PASS] {tf.relative_to(module_dir)} (cloud-free verified)")

    print(f"Pre-flight safety validation SUCCESSFUL for {module_dir.name}.")
    return [str(p) for p in test_files]

def main():
    parser = argparse.ArgumentParser(description="InfraFlow Terraform Pre-Flight Safety Validator")
    parser.add_argument("--module", required=True, help="Path to Terraform module root")
    args = parser.parse_args()

    try:
        validated_files = validate_module(args.module)
        sys.exit(0)
    except SafetyViolation as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"::error::Unexpected validation error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
