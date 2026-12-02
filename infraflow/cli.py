#!/usr/bin/env python3
"""
InfraFlow Unified Platform CLI & Developer Experience Diagnostic Engine (Milestone G10.1 / G10.1.1)

Canonical public CLI facade and argument dispatcher delegating core domain responsibilities
to cohesive internal modules (`constants`, `sanitization`, `terminal`, `policy_enhancer`,
`environment`, `doctor`, and `commands`).
"""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from infraflow.commands import CLIHandlers
from infraflow.constants import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_SECURITY,
    PLATFORM_CANONICAL_REF,
    PLATFORM_VERSION,
)
from infraflow.doctor import DiagnosticCheck, PlatformDoctor
from infraflow.environment import (
    find_binary,
    get_environment_with_local_bin,
    get_policies_dir,
    get_repo_root,
    get_scripts_dir,
    load_script_module,
)
from infraflow.locking import LocalFSDriver, LockError, LockRecord, ResourceIdentityError, SecurityViolationError
from infraflow.policy_enhancer import PolicyErrorEnhancer, PolicyViolation
from infraflow.registrar import ConsumerRegistrar, RegistrationError, RegistrationSecurityError
from infraflow.resources import (
    get_default_lock_dir,
    get_manifest_path as res_get_manifest_path,
    get_policies_dir as res_get_policies_dir,
    get_scripts_dir as res_get_scripts_dir,
    get_source_repo_root,
    get_templates_dir as res_get_templates_dir,
    is_source_checkout,
    load_packaged_script,
)
from infraflow.sanitization import (
    PathValidator,
    RE_AWS_ACCESS_KEY,
    RE_AWS_SECRET_KEY,
    RE_BEARER_AUTH,
    RE_GENERIC_SECRET,
    RE_GITHUB_PAT,
    RE_PRIVATE_KEY,
    SecretSanitizer,
    SecurityValidationError,
)
from infraflow.scaffold import (
    ConsumerScaffolder,
    SUPPORTED_ADAPTERS as SCAFFOLD_ADAPTERS,
    SUPPORTED_ENVIRONMENTS as SCAFFOLD_ENVIRONMENTS,
    SUPPORTED_WORKLOAD_TYPES as SCAFFOLD_WORKLOAD_TYPES,
    ScaffoldingError,
    ScaffoldingSecurityError,
)
from infraflow.terminal import Color

# Module-level path bindings preserved for backward-compatible callers
REPO_ROOT = get_repo_root()
SCRIPTS_DIR = get_scripts_dir()
POLICIES_DIR = get_policies_dir()

__all__ = [
    "PLATFORM_VERSION",
    "PLATFORM_CANONICAL_REF",
    "EXIT_OK",
    "EXIT_ERROR",
    "EXIT_SECURITY",
    "REPO_ROOT",
    "SCRIPTS_DIR",
    "POLICIES_DIR",
    "RE_AWS_ACCESS_KEY",
    "RE_AWS_SECRET_KEY",
    "RE_GITHUB_PAT",
    "RE_PRIVATE_KEY",
    "RE_GENERIC_SECRET",
    "RE_BEARER_AUTH",
    "get_repo_root",
    "get_scripts_dir",
    "get_policies_dir",
    "find_binary",
    "get_environment_with_local_bin",
    "load_script_module",
    "SecretSanitizer",
    "SecurityValidationError",
    "PathValidator",
    "Color",
    "PolicyViolation",
    "PolicyErrorEnhancer",
    "DiagnosticCheck",
    "PlatformDoctor",
    "CLIHandlers",
    "ConsumerScaffolder",
    "ScaffoldingError",
    "ScaffoldingSecurityError",
    "SCAFFOLD_ADAPTERS",
    "SCAFFOLD_ENVIRONMENTS",
    "SCAFFOLD_WORKLOAD_TYPES",
    "ConsumerRegistrar",
    "RegistrationError",
    "RegistrationSecurityError",
    "LocalFSDriver",
    "LockRecord",
    "LockError",
    "ResourceIdentityError",
    "SecurityViolationError",
    "get_default_lock_dir",
    "is_source_checkout",
    "get_source_repo_root",
    "res_get_scripts_dir",
    "res_get_policies_dir",
    "res_get_templates_dir",
    "res_get_manifest_path",
    "load_packaged_script",
    "build_parser",
    "main",
]


def build_parser() -> argparse.ArgumentParser:
    """Builds the top-level infraflow CLI argument parser and all subcommands."""
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output to stdout.",
    )
    common_parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable detailed diagnostic and trace output.",
    )
    common_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal color output.",
    )
    common_parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress verbose and non-essential output.",
    )

    parser = argparse.ArgumentParser(
        prog="infraflow",
        description="InfraFlow Unified Platform CLI & Developer Experience Diagnostic Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[common_parser],
    )

    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"infraflow version {PLATFORM_VERSION} (commit: {PLATFORM_CANONICAL_REF})",
        help="Show platform version and exit.",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Command: doctor
    p_doctor = subparsers.add_parser(
        "doctor",
        help="Run 12-dimension environment & platform diagnostics.",
        parents=[common_parser],
    )
    p_doctor.add_argument("--strict", action="store_true", help="Fail with non-zero exit code on any warning.")

    # Command: validate
    p_val = subparsers.add_parser(
        "validate",
        help="Validate consumer configs, fleet manifests, or OPA policies.",
        parents=[common_parser],
    )
    p_val.add_argument("-c", "--config", type=Path, help="Path to consumer infraflow.config.yaml.")
    p_val.add_argument("-r", "--repo-dir", type=Path, help="Path to consumer repository directory.")
    p_val.add_argument(
        "-m",
        "--manifest",
        type=Path,
        nargs="?",
        const=Path("__DEFAULT__"),
        default=None,
        help="Path to fleet-manifest.yaml (default: auto-discovered packaged manifest).",
    )
    p_val.add_argument("-p", "--policy-file", type=Path, help="Path to Rego policy file or policy directory.")
    p_val.add_argument("-i", "--input-file", type=Path, help="Path to input HCL, JSON, or YAML file to evaluate.")
    p_val.add_argument("-n", "--namespace", type=str, help="OPA policy namespace to evaluate against.")
    p_val.add_argument("--export-governance-payload", type=Path, help="Export normalized governance JSON payload.")

    # Command: drift
    p_drift = subparsers.add_parser(
        "drift",
        help="Continuous state and speculative drift detection simulation.",
        parents=[common_parser],
    )
    p_drift.add_argument("-e", "--expected", type=Path, required=True, help="Expected infrastructure state JSON snapshot.")
    p_drift.add_argument("-o", "--observed", type=Path, required=True, help="Observed infrastructure state JSON snapshot.")
    p_drift.add_argument("--provider", choices=["aws", "azure", "gcp"], help="Filter or validate target cloud provider.")
    p_drift.add_argument("--workspace", type=str, help="Validate target workspace identity.")
    p_drift.add_argument("--repository", type=str, help="Validate target repository reference.")
    p_drift.add_argument("--enforce-zero-drift", action="store_true", help="Fail with non-zero code if any drift detected.")
    p_drift.add_argument("--output-json", type=Path, help="Write JSON drift report to specified path.")
    p_drift.add_argument("--output-markdown", type=Path, help="Write Markdown drift report to specified path.")
    p_drift.add_argument("--emit-telemetry", action="store_true", help="Emit structured telemetry event.")
    p_drift.add_argument("--telemetry-output", type=Path, help="Destination file for telemetry JSONL events.")

    # Command: upgrade
    p_up = subparsers.add_parser(
        "upgrade",
        help="Plan or orchestrate fleet upgrade campaigns and rollbacks.",
        parents=[common_parser],
    )
    p_up.add_argument(
        "-m",
        "--manifest",
        type=Path,
        nargs="?",
        const=Path("__DEFAULT__"),
        default=None,
        help="Path to fleet-manifest.yaml (default: auto-discovered packaged manifest).",
    )
    p_up.add_argument("--fleet-root", type=Path, help="Path to fleet consumers directory.")
    p_up.add_argument("--platform-dir", type=Path, help="Path to platform repository directory.")
    p_up.add_argument("--candidate-sha", type=str, help="Candidate commit SHA for upgrade.")
    p_up.add_argument("--plan", action="store_true", help="Generate fleet upgrade plan (dry-run).")
    p_up.add_argument("--apply", action="store_true", help="Apply upgrade across consumers.")
    p_up.add_argument("--rollback", action="store_true", help="Rollback consumers to rollback SHA.")
    p_up.add_argument("--stage", choices=["canary", "progressive", "all"], default="all", help="Target rollout stage.")
    p_up.add_argument("--consumer", type=str, help="Target specific consumer ID.")
    p_up.add_argument("--check-drift", action="store_true", help="Check drift prior to upgrade.")
    p_up.add_argument("--campaign-file", type=Path, help="Path to campaign state file.")
    p_up.add_argument("--create-campaign", action="store_true", help="Create new upgrade campaign.")
    p_up.add_argument("--execute-stage", choices=["canary", "progressive"], help="Execute upgrade campaign stage.")
    p_up.add_argument("--created-by", type=str, default="infraflow-cli", help="Campaign creator identifier.")
    p_up.add_argument("--dry-run", action="store_true", help="Dry run campaign stage execution.")
    p_up.add_argument("--emit-telemetry", action="store_true", help="Emit upgrade telemetry event.")

    # Command: init
    p_init = subparsers.add_parser(
        "init",
        help="Scaffold a new self-service consumer infrastructure repository.",
        parents=[common_parser],
    )
    p_init.add_argument("-n", "--name", "--consumer-id", dest="consumer_id", type=str, help="Consumer identifier (lowercase alphanumeric with hyphens).")
    p_init.add_argument("-r", "--repo", "--repository", dest="repository", type=str, help="Repository identity (e.g. TM-threemavithana/infraflow-consumer-app).")
    p_init.add_argument("-a", "--adapter", "--provider", dest="adapter", choices=sorted(list(SCAFFOLD_ADAPTERS)), help="Target cloud provider adapter.")
    p_init.add_argument("-e", "--environment", "--env", dest="environment", default="dev", choices=sorted(list(SCAFFOLD_ENVIRONMENTS)), help="Target deployment environment (default: dev).")
    p_init.add_argument("-w", "--workload-type", dest="workload_type", default="general", choices=sorted(list(SCAFFOLD_WORKLOAD_TYPES)), help="Workload category (default: general).")
    p_init.add_argument("-t", "--team", dest="team", default="platform-engineering", help="Owning engineering team (default: platform-engineering).")
    p_init.add_argument("-o", "--output-dir", dest="output_dir", type=Path, help="Destination directory (default: ./<consumer-id>).")
    p_init.add_argument("--platform-sha", dest="platform_sha", type=str, help="Platform commit SHA to pin (40-char hex).")
    p_init.add_argument("--terraform-version", dest="terraform_version", default="1.10.4", help="Terraform CLI version constraint.")
    p_init.add_argument("-f", "--force", action="store_true", help="Allow scaffolding into an existing non-empty directory.")
    p_init.add_argument("-i", "--interactive", action="store_true", help="Prompt interactively for onboarding parameters.")

    # Command: register
    p_reg = subparsers.add_parser(
        "register",
        help="Validate and register a consumer repository in the central fleet manifest.",
        parents=[common_parser],
    )
    p_reg.add_argument("-c", "--config", type=Path, help="Path to consumer infraflow.config.yaml or consumer root directory.")
    p_reg.add_argument(
        "-m",
        "--manifest",
        type=Path,
        nargs="?",
        const=Path("__DEFAULT__"),
        default=None,
        help="Path to central fleet-manifest.yaml (default: auto-discovered).",
    )
    p_reg.add_argument("-r", "--repo", "--repository", dest="repository", type=str, help="Override repository identity in fleet manifest.")
    p_reg.add_argument("--stage", choices=["canary", "progressive"], default="progressive", help="Rollout upgrade stage (default: progressive).")
    p_reg.add_argument("--status", default="registered", help="Initial consumer lifecycle status (default: registered).")
    p_reg.add_argument("--max-allowed-deletions", type=int, help="Override maximum permitted resource deletions (0-25).")
    p_reg.add_argument("--caller-workflow", type=str, default=".github/workflows/infraflow-ci.yml", help="Path to caller workflow within consumer repository.")
    p_reg.add_argument("--dry-run", "--preview", dest="dry_run", action="store_true", help="Preview proposed manifest changes without modifying disk.")

    # Command: lock
    p_lock = subparsers.add_parser(
        "lock",
        help="Inspect and query distributed infrastructure state locks.",
        parents=[common_parser],
    )
    lock_subparsers = p_lock.add_subparsers(dest="lock_action", help="Lock actions")
    p_lock_inspect = lock_subparsers.add_parser(
        "inspect",
        help="Inspect an authoritative lock record.",
        parents=[common_parser],
    )
    p_lock_inspect.add_argument("key", type=str, help="Canonical lock key or 64-char fingerprint.")
    p_lock_inspect.add_argument("-d", "--lock-dir", type=Path, help="Storage directory for LocalFS locks.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Entrypoint for the infraflow CLI across console script and python -m invocations."""
    parser = build_parser()
    args = parser.parse_args(argv)

    Color.configure(enabled=not args.no_color)

    if not args.command:
        parser.print_help()
        return EXIT_OK

    handler_map = {
        "doctor": CLIHandlers.handle_doctor,
        "validate": CLIHandlers.handle_validate,
        "drift": CLIHandlers.handle_drift,
        "upgrade": CLIHandlers.handle_upgrade,
        "init": CLIHandlers.handle_init,
        "register": CLIHandlers.handle_register,
        "lock": CLIHandlers.handle_lock,
    }
    handler = handler_map.get(args.command)
    if handler is None:
        parser.print_help()
        return EXIT_OK

    try:
        return handler(args)
    except (SecurityValidationError, ScaffoldingSecurityError, RegistrationSecurityError) as sve:
        print(f"[SECURITY ERROR] {sve}", file=sys.stderr)
        return EXIT_SECURITY
    except (ScaffoldingError, RegistrationError) as oe:
        print(f"[ERROR] {oe}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as e:
        if args.verbose:
            import traceback

            traceback.print_exc()
        else:
            print(f"[ERROR] {e}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
