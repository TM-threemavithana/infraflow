"""12-dimension non-destructive platform diagnostics engine."""

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from infraflow.environment import (
    find_binary as _default_find_binary,
    get_environment_with_local_bin as _default_get_env,
    get_policies_dir as _default_get_policies_dir,
    get_repo_root as _default_get_repo_root,
    get_scripts_dir as _default_get_scripts_dir,
    load_script_module as _default_load_script_module,
    resolve_facade_attr,
)
from infraflow.resources import (
    get_manifest_path as res_get_manifest_path,
    get_templates_dir as res_get_templates_dir,
    is_source_checkout,
)


@dataclass
class DiagnosticCheck:
    """Single health check result produced by PlatformDoctor."""

    id: str
    name: str
    status: str  # PASS, WARNING, FAIL
    details: str
    version: Optional[str] = None
    path: Optional[str] = None
    remediation: Optional[str] = None


class PlatformDoctor:
    """Performs deep, non-destructive health checks across 12 platform dimensions."""

    def __init__(self, repo_root: Optional[Path] = None):
        self.is_standalone = not is_source_checkout() and "INFRAFLOW_REPO_ROOT" not in os.environ
        get_repo_root_fn = resolve_facade_attr("get_repo_root", _default_get_repo_root)
        get_env_fn = resolve_facade_attr("get_environment_with_local_bin", _default_get_env)

        if repo_root is None:
            env_root = os.environ.get("INFRAFLOW_REPO_ROOT")
            if env_root and Path(env_root).is_dir():
                self.repo_root = Path(env_root).resolve()
                self.is_standalone = False
            elif (Path.cwd() / "policies").is_dir() and (Path.cwd() / ".github").is_dir():
                self.repo_root = Path.cwd().resolve()
                self.is_standalone = False
            else:
                self.repo_root = get_repo_root_fn()
        else:
            self.repo_root = repo_root
            if (repo_root / "scripts" / "simulate-drift.py").is_file() and (repo_root / "pyproject.toml").is_file():
                self.is_standalone = False
            elif not (repo_root / "pyproject.toml").is_file():
                self.is_standalone = True

        self.env: Dict[str, str] = get_env_fn()

    def run_all_checks(self) -> List[DiagnosticCheck]:
        """Executes all 12 platform readiness checks in deterministic order."""
        return [
            self._check_python(),
            self._check_terraform(),
            self._check_git(),
            self._check_tflint(),
            self._check_trivy(),
            self._check_conftest(),
            self._check_actionlint(),
            self._check_zizmor(),
            self._check_directory_structure(),
            self._check_policies_and_config(),
            self._check_python_dependencies(),
            self._check_git_state(),
        ]

    @staticmethod
    def _find_binary(name: str) -> Optional[str]:
        return resolve_facade_attr("find_binary", _default_find_binary)(name)

    def _check_cli_tool(
        self,
        *,
        check_id: str,
        name: str,
        binary: str,
        version_args: List[str],
        version_pattern: str,
        missing_status: str,
        missing_details: str,
        missing_remediation: str,
        pass_details_template: str,
        exec_fail_prefix: str,
    ) -> DiagnosticCheck:
        """Runs a uniform binary presence and version check."""
        bin_path = self._find_binary(binary)
        if not bin_path:
            return DiagnosticCheck(
                id=check_id,
                name=name,
                status=missing_status,
                details=missing_details,
                remediation=missing_remediation,
            )
        try:
            res = subprocess.run([bin_path, *version_args], capture_output=True, text=True, env=self.env, check=False)
            v_match = re.search(version_pattern, res.stdout)
            v_str = v_match.group(1) if v_match else "installed"
            return DiagnosticCheck(
                id=check_id,
                name=name,
                status="PASS",
                details=pass_details_template.format(version=v_str),
                version=v_str,
                path=bin_path,
            )
        except Exception as e:
            return DiagnosticCheck(
                id=check_id,
                name=name,
                status=missing_status,
                details=f"{exec_fail_prefix} {bin_path} but {e}",
            )

    def _check_python(self) -> DiagnosticCheck:
        v = sys.version_info
        version_str = f"{v.major}.{v.minor}.{v.micro}"
        if (v.major, v.minor) >= (3, 10):
            return DiagnosticCheck(
                id="DOC-01-PYTHON",
                name="Python Runtime (>= 3.10)",
                status="PASS",
                details=f"Python {version_str} meets platform requirements (>= 3.10).",
                version=version_str,
                path=sys.executable,
            )
        return DiagnosticCheck(
            id="DOC-01-PYTHON",
            name="Python Runtime (>= 3.10)",
            status="FAIL",
            details=f"Python {version_str} is unsupported. InfraFlow requires Python >= 3.10.",
            version=version_str,
            path=sys.executable,
            remediation="Upgrade Python runtime to version 3.10 or higher.",
        )

    def _check_terraform(self) -> DiagnosticCheck:
        tf_bin = self._find_binary("terraform")
        if not tf_bin:
            return DiagnosticCheck(
                id="DOC-02-TERRAFORM",
                name="Terraform CLI (>= 1.6.0)",
                status="FAIL",
                details="Terraform CLI binary not found in PATH or standard bin paths.",
                remediation="Install HashiCorp Terraform CLI (>= 1.6.0) from https://developer.hashicorp.com/terraform/install.",
            )
        try:
            res = subprocess.run([tf_bin, "version", "-json"], capture_output=True, text=True, env=self.env, check=False)
            if res.returncode == 0:
                data = json.loads(res.stdout)
                version_str = data.get("terraform_version", "unknown")
            else:
                res_txt = subprocess.run([tf_bin, "version"], capture_output=True, text=True, env=self.env, check=False)
                match = re.search(r"v?([0-9]+\.[0-9]+\.[0-9]+)", res_txt.stdout)
                version_str = match.group(1) if match else "unknown"

            parts = [int(p) for p in re.findall(r"\d+", version_str)[:3]]
            if len(parts) >= 2 and (parts[0], parts[1]) >= (1, 6):
                return DiagnosticCheck(
                    id="DOC-02-TERRAFORM",
                    name="Terraform CLI (>= 1.6.0)",
                    status="PASS",
                    details=f"Terraform v{version_str} meets requirements (>= 1.6.0).",
                    version=version_str,
                    path=tf_bin,
                )
            return DiagnosticCheck(
                id="DOC-02-TERRAFORM",
                name="Terraform CLI (>= 1.6.0)",
                status="WARNING",
                details=f"Terraform v{version_str} detected, but InfraFlow requires >= 1.6.0.",
                version=version_str,
                path=tf_bin,
                remediation="Upgrade Terraform CLI to 1.6.0 or higher.",
            )
        except Exception as e:
            return DiagnosticCheck(
                id="DOC-02-TERRAFORM",
                name="Terraform CLI (>= 1.6.0)",
                status="FAIL",
                details=f"Failed to query Terraform CLI version: {e}",
                path=tf_bin,
                remediation="Verify Terraform installation and executable permissions.",
            )

    def _check_git(self) -> DiagnosticCheck:
        git_bin = self._find_binary("git")
        if not git_bin:
            return DiagnosticCheck(
                id="DOC-03-GIT",
                name="Git Version Control CLI",
                status="FAIL",
                details="Git binary not found in PATH or standard system paths.",
                remediation="Install Git CLI package (e.g. apt-get install git or brew install git).",
            )
        try:
            res = subprocess.run([git_bin, "--version"], capture_output=True, text=True, env=self.env, check=False)
            v_match = re.search(r"version\s+([0-9\.]+)", res.stdout)
            version_str = v_match.group(1) if v_match else "installed"
            return DiagnosticCheck(
                id="DOC-03-GIT",
                name="Git Version Control CLI",
                status="PASS",
                details=f"Git {version_str} available.",
                version=version_str,
                path=git_bin,
            )
        except Exception as e:
            return DiagnosticCheck(
                id="DOC-03-GIT",
                name="Git Version Control CLI",
                status="FAIL",
                details=f"Failed to execute git: {e}",
                remediation="Ensure git is executable.",
            )

    def _check_tflint(self) -> DiagnosticCheck:
        return self._check_cli_tool(
            check_id="DOC-04-TFLINT",
            name="TFLint Security & Quality Linter",
            binary="tflint",
            version_args=["--version"],
            version_pattern=r"version\s+([0-9\.]+)",
            missing_status="WARNING",
            missing_details="TFLint binary not detected.",
            missing_remediation="Install TFLint from https://github.com/terraform-linters/tflint.",
            pass_details_template="TFLint v{version} operational.",
            exec_fail_prefix="TFLint found at",
        )

    def _check_trivy(self) -> DiagnosticCheck:
        return self._check_cli_tool(
            check_id="DOC-05-TRIVY",
            name="Trivy Vulnerability & IaC Scanner",
            binary="trivy",
            version_args=["--version"],
            version_pattern=r"Version:\s+([0-9\.]+)",
            missing_status="WARNING",
            missing_details="Trivy scanner binary not detected.",
            missing_remediation="Install Trivy from https://aquasecurity.github.io/trivy/latest/getting-started/installation/.",
            pass_details_template="Trivy v{version} operational.",
            exec_fail_prefix="Trivy found at",
        )

    def _check_conftest(self) -> DiagnosticCheck:
        return self._check_cli_tool(
            check_id="DOC-06-CONFTEST",
            name="Conftest Open Policy Agent (OPA)",
            binary="conftest",
            version_args=["--version"],
            version_pattern=r"Conftest:\s+([0-9\.]+)",
            missing_status="FAIL",
            missing_details="Conftest binary not detected. Policy enforcement cannot run.",
            missing_remediation="Install Conftest from https://www.conftest.dev/install/ or place in ~/.local/bin/conftest.",
            pass_details_template="Conftest v{version} operational with OPA engine.",
            exec_fail_prefix="Conftest found at",
        )

    def _check_actionlint(self) -> DiagnosticCheck:
        return self._check_cli_tool(
            check_id="DOC-07-ACTIONLINT",
            name="Actionlint GitHub Actions Linter",
            binary="actionlint",
            version_args=["-version"],
            version_pattern=r"([0-9]+\.[0-9]+\.[0-9]+)",
            missing_status="WARNING",
            missing_details="Actionlint binary not detected.",
            missing_remediation="Install actionlint from https://github.com/rhysd/actionlint.",
            pass_details_template="Actionlint v{version} operational.",
            exec_fail_prefix="Actionlint found at",
        )

    def _check_zizmor(self) -> DiagnosticCheck:
        return self._check_cli_tool(
            check_id="DOC-08-ZIZMOR",
            name="Zizmor GitHub Actions Security Auditor",
            binary="zizmor",
            version_args=["--version"],
            version_pattern=r"zizmor\s+([0-9\.]+)",
            missing_status="WARNING",
            missing_details="Zizmor binary not detected.",
            missing_remediation="Install zizmor via cargo (cargo install zizmor) or GitHub release.",
            pass_details_template="Zizmor v{version} operational.",
            exec_fail_prefix="Zizmor found at",
        )

    def _check_directory_structure(self) -> DiagnosticCheck:
        get_scripts_fn = resolve_facade_attr("get_scripts_dir", _default_get_scripts_dir)
        get_policies_fn = resolve_facade_attr("get_policies_dir", _default_get_policies_dir)

        if self.is_standalone:
            try:
                scripts_d = get_scripts_fn()
                policies_d = get_policies_fn()
                templates_d = res_get_templates_dir()
                manifest_f = res_get_manifest_path()

                missing = []
                if not scripts_d.is_dir():
                    missing.append("scripts")
                if not policies_d.is_dir():
                    missing.append("policies")
                if not templates_d.is_dir():
                    missing.append("templates")
                if not manifest_f.is_file():
                    missing.append("config/fleet-manifest.yaml")

                if not missing:
                    return DiagnosticCheck(
                        id="DOC-09-RESOURCES",
                        name="Platform Packaged Resources",
                        status="PASS",
                        details="All core packaged resources present and verified (scripts, policies, templates, config).",
                        path=str(scripts_d.parent),
                    )
                return DiagnosticCheck(
                    id="DOC-09-RESOURCES",
                    name="Platform Packaged Resources",
                    status="FAIL",
                    details=f"Missing packaged platform resources: {', '.join(missing)}.",
                    remediation="Reinstall the infraflow package: pip install --force-reinstall infraflow.",
                )
            except Exception as e:
                return DiagnosticCheck(
                    id="DOC-09-RESOURCES",
                    name="Platform Packaged Resources",
                    status="FAIL",
                    details=f"Failed to locate packaged platform resources: {e}",
                    remediation="Reinstall the infraflow package: pip install --force-reinstall infraflow.",
                )

        required_dirs = [
            ".github/workflows",
            "policies",
            "scripts",
            "docs",
            "config",
            "tests",
        ]
        missing = [d for d in required_dirs if not (self.repo_root / d).is_dir()]

        if not missing:
            return DiagnosticCheck(
                id="DOC-09-DIRS",
                name="Platform Directory Hierarchy",
                status="PASS",
                details=f"All {len(required_dirs)} core platform directories present ({', '.join(required_dirs)}).",
                path=str(self.repo_root),
            )
        return DiagnosticCheck(
            id="DOC-09-DIRS",
            name="Platform Directory Hierarchy",
            status="FAIL",
            details=f"Missing mandatory platform directories: {', '.join(missing)}.",
            remediation="Ensure the CLI is executed from the InfraFlow platform repository root or configure INFRAFLOW_REPO_ROOT.",
        )

    def _check_policies_and_config(self) -> DiagnosticCheck:
        get_policies_fn = resolve_facade_attr("get_policies_dir", _default_get_policies_dir)
        load_script_fn = resolve_facade_attr("load_script_module", _default_load_script_module)

        policies_dir = get_policies_fn() if self.is_standalone else (self.repo_root / "policies")
        essential_policies = [
            "aws/s3.rego",
            "azure/storage_backend.rego",
            "gcp/wif_oidc.rego",
            "governance/consumer_governance.rego",
            "common/tags.rego",
        ]
        missing = [p for p in essential_policies if not (policies_dir / p).is_file()]
        if missing:
            return DiagnosticCheck(
                id="DOC-10-POLICIES",
                name="Core Security & Governance Policies",
                status="FAIL",
                details=f"Missing essential Rego policies: {', '.join(missing)}.",
                remediation="Restore the missing Rego policy files from repository history.",
            )

        manifest_path = None
        if self.is_standalone:
            try:
                manifest_path = res_get_manifest_path()
            except Exception:
                pass
        else:
            manifest_path = self.repo_root / "config" / "fleet-manifest.yaml"
            if not manifest_path.is_file():
                manifest_path = self.repo_root / "fleet-manifest.yaml"

        manifest_note = ""
        if manifest_path and manifest_path.is_file():
            try:
                plan_mod = load_script_fn("plan_fleet_upgrade", "plan-fleet-upgrade.py")
                plan_mod.load_manifest(manifest_path)
                manifest_note = f" ({manifest_path.name} validated)"
            except Exception as e:
                return DiagnosticCheck(
                    id="DOC-10-POLICIES",
                    name="Core Security & Governance Policies",
                    status="WARNING",
                    details=f"Policies present, but fleet manifest has schema error: {e}",
                    remediation="Correct fleet manifest schema syntax.",
                )

        return DiagnosticCheck(
            id="DOC-10-POLICIES",
            name="Core Security & Governance Policies",
            status="PASS",
            details=f"All 5 core Rego policy contracts verified intact{manifest_note}.",
            path=str(policies_dir),
        )

    def _check_python_dependencies(self) -> DiagnosticCheck:
        missing_pkgs = []
        try:
            import yaml  # noqa: F401
        except ImportError:
            missing_pkgs.append("pyyaml")

        try:
            import cryptography  # noqa: F401
        except ImportError:
            missing_pkgs.append("cryptography")

        if not missing_pkgs:
            return DiagnosticCheck(
                id="DOC-11-PYDEPS",
                name="Python Dependencies (PyYAML, Cryptography)",
                status="PASS",
                details="All mandatory Python libraries available (PyYAML, cryptography).",
            )
        return DiagnosticCheck(
            id="DOC-11-PYDEPS",
            name="Python Dependencies (PyYAML, Cryptography)",
            status="FAIL",
            details=f"Missing required Python packages: {', '.join(missing_pkgs)}.",
            remediation=f"Install missing dependencies: pip install {' '.join(missing_pkgs)}.",
        )

    def _check_git_state(self) -> DiagnosticCheck:
        if self.is_standalone:
            return DiagnosticCheck(
                id="DOC-12-GITSTATE",
                name="Repository & Git Workspace State",
                status="PASS",
                details="InfraFlow running in standalone installed package mode outside platform repository.",
            )
        git_bin = self._find_binary("git")
        if not git_bin:
            return DiagnosticCheck(
                id="DOC-12-GITSTATE",
                name="Repository & Git Workspace State",
                status="WARNING",
                details="Git binary not available to inspect repository state.",
            )
        try:
            branch_res = subprocess.run(
                [git_bin, "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            branch = branch_res.stdout.strip() if branch_res.returncode == 0 else "unknown"

            sha_res = subprocess.run(
                [git_bin, "rev-parse", "HEAD"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            sha = sha_res.stdout.strip()[:8] if sha_res.returncode == 0 else "unknown"

            status_res = subprocess.run(
                [git_bin, "status", "--porcelain"],
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            uncommitted = [line for line in status_res.stdout.splitlines() if line.strip()]

            if not uncommitted:
                return DiagnosticCheck(
                    id="DOC-12-GITSTATE",
                    name="Repository & Git Workspace State",
                    status="PASS",
                    details=f"Clean working tree on branch '{branch}' (commit {sha}).",
                    version=sha,
                )
            return DiagnosticCheck(
                id="DOC-12-GITSTATE",
                name="Repository & Git Workspace State",
                status="WARNING",
                details=f"Branch '{branch}' (commit {sha}) has {len(uncommitted)} uncommitted change(s).",
                version=sha,
                remediation="Commit or stash pending modifications before performing fleet operations.",
            )
        except Exception as e:
            return DiagnosticCheck(
                id="DOC-12-GITSTATE",
                name="Repository & Git Workspace State",
                status="WARNING",
                details=f"Failed to inspect git repository status: {e}",
            )
