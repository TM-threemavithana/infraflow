#!/usr/bin/env python3
"""
Phase 7 Architecture Modularization & Portability Regression Tests.

Verifies:
1. Canonical public facade equivalence and mock.patch compatibility on infraflow.cli.
2. Strict acyclic dependency boundaries across extracted infraflow modules.
3. Absence of hardcoded user home/project paths and CI sudo fixture steps.
4. Working-directory-independent and HOME-isolated portability of platform scripts and CLI.
"""

import ast
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import infraflow.cli as infraflow_cli
import infraflow.commands as infraflow_commands
import infraflow.constants as infraflow_constants
import infraflow.doctor as infraflow_doctor
import infraflow.environment as infraflow_env
import infraflow.policy_enhancer as infraflow_policy
import infraflow.sanitization as infraflow_sanitization
import infraflow.terminal as infraflow_terminal


class TestCLIFacadeAndBoundaries(unittest.TestCase):
    """Validates backward-compatible public API exports and acyclic module boundaries."""

    def test_01_public_facade_symbol_identity_preserved(self):
        self.assertIs(infraflow_cli.SecretSanitizer, infraflow_sanitization.SecretSanitizer)
        self.assertIs(infraflow_cli.PathValidator, infraflow_sanitization.PathValidator)
        self.assertIs(infraflow_cli.SecurityValidationError, infraflow_sanitization.SecurityValidationError)
        self.assertIs(infraflow_cli.Color, infraflow_terminal.Color)
        self.assertIs(infraflow_cli.PolicyViolation, infraflow_policy.PolicyViolation)
        self.assertIs(infraflow_cli.PolicyErrorEnhancer, infraflow_policy.PolicyErrorEnhancer)
        self.assertIs(infraflow_cli.DiagnosticCheck, infraflow_doctor.DiagnosticCheck)
        self.assertIs(infraflow_cli.PlatformDoctor, infraflow_doctor.PlatformDoctor)
        self.assertIs(infraflow_cli.CLIHandlers, infraflow_commands.CLIHandlers)
        self.assertIs(infraflow_cli.find_binary, infraflow_env.find_binary)
        self.assertEqual(infraflow_cli.EXIT_OK, infraflow_constants.EXIT_OK)
        self.assertEqual(infraflow_cli.EXIT_ERROR, infraflow_constants.EXIT_ERROR)
        self.assertEqual(infraflow_cli.EXIT_SECURITY, infraflow_constants.EXIT_SECURITY)
        self.assertEqual(infraflow_cli.PLATFORM_VERSION, infraflow_constants.PLATFORM_VERSION)

    def test_02_facade_monkeypatch_propagation_preserved(self):
        # Patching find_binary on infraflow.cli must affect doctor and CLI validate handlers
        doc = infraflow_doctor.PlatformDoctor(REPO_ROOT)
        with mock.patch.object(infraflow_cli, "find_binary", return_value=None):
            chk = doc._check_terraform()
            self.assertEqual(chk.status, "FAIL")

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            tf.write('{"resource_changes": []}')
            input_path = tf.name
        try:
            with mock.patch.object(infraflow_cli, "find_binary", return_value=None):
                rc = infraflow_cli.main(["validate", "--input-file", input_path])
            self.assertEqual(rc, infraflow_cli.EXIT_ERROR)
        finally:
            os.unlink(input_path)

    def test_03_acyclic_module_dependency_graph(self):
        allowed_deps = {
            "constants.py": set(),
            "sanitization.py": set(),
            "terminal.py": set(),
            "policy_enhancer.py": set(),
            "environment.py": {"resources"},
            "doctor.py": {"environment", "resources"},
            "commands.py": {
                "constants",
                "doctor",
                "environment",
                "locking",
                "policy_enhancer",
                "registrar",
                "resources",
                "sanitization",
                "scaffold",
                "terminal",
            },
            "cli.py": {
                "commands",
                "constants",
                "doctor",
                "environment",
                "locking",
                "policy_enhancer",
                "registrar",
                "resources",
                "sanitization",
                "scaffold",
                "terminal",
            },
        }
        pkg_dir = REPO_ROOT / "infraflow"
        for filename, allowed in allowed_deps.items():
            tree = ast.parse((pkg_dir / filename).read_text(encoding="utf-8"))
            imported_internal = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("infraflow."):
                    imported_internal.add(node.module.split(".")[1])
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("infraflow."):
                            imported_internal.add(alias.name.split(".")[1])
            unexpected = imported_internal - allowed
            self.assertEqual(
                unexpected,
                set(),
                f"{filename} introduced disallowed/cyclic internal imports: {unexpected}",
            )

    def test_04_independent_submodule_import_order_succeeds(self):
        orders = [
            "import infraflow.constants, infraflow.sanitization, infraflow.terminal, infraflow.policy_enhancer, infraflow.environment, infraflow.doctor, infraflow.commands, infraflow.cli",
            "import infraflow.commands, infraflow.doctor, infraflow.cli, infraflow.constants",
            "import infraflow.cli; from infraflow import doctor, commands, sanitization",
        ]
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT)
        for stmt in orders:
            res = subprocess.run(
                [sys.executable, "-c", stmt],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"Import failed for '{stmt}': {res.stderr}")


class TestPortabilityAndEnvironmentIndependence(unittest.TestCase):
    """Validates removal of hardcoded host paths, CI sudo, and cwd/HOME independence."""

    def test_05_no_hardcoded_developer_home_paths_or_ci_sudo_fixtures(self):
        forbidden_tokens = ["/home/tharuka", "/Users/"]
        scan_roots = [REPO_ROOT / "infraflow", REPO_ROOT / "scripts", REPO_ROOT / "tests", REPO_ROOT / ".github"]
        for root in scan_roots:
            for path in root.rglob("*"):
                if not path.is_file() or path.suffix not in {".py", ".yml", ".yaml", ".sh"}:
                    continue
                if path.resolve() == Path(__file__).resolve():
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
                for tok in forbidden_tokens:
                    self.assertNotIn(
                        tok,
                        text,
                        f"Hardcoded machine-specific path '{tok}' found in {path.relative_to(REPO_ROOT)}",
                    )

        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("Setup Local Test Fixture Paths", ci_yml)
        self.assertNotIn("sudo mkdir", ci_yml)
        self.assertNotIn("sudo cp", ci_yml)

    def test_06_fleet_scripts_and_cli_work_from_isolated_cwd_and_home(self):
        with tempfile.TemporaryDirectory(prefix="infraflow-portable-cwd-") as td:
            isolated_dir = Path(td)
            fake_home = isolated_dir / "home"
            fake_home.mkdir()
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(fake_home),
                "PYTHONPATH": str(REPO_ROOT),
                "PYTHONDONTWRITEBYTECODE": "1",
            }

            # 1. plan-fleet-upgrade.py runs cleanly from unrelated cwd and locates repo manifest/platform portably
            res_list = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "plan-fleet-upgrade.py"),
                    "--manifest",
                    str(REPO_ROOT / "config" / "fleet-manifest.yaml"),
                    "--list",
                    "--json",
                ],
                cwd=str(isolated_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_list.returncode, 0, res_list.stderr)
            consumers = json.loads(res_list.stdout)
            self.assertGreaterEqual(len(consumers), 3)

            # 2. Explicit missing --fleet-root fails closed cleanly rather than falling back silently
            missing_fleet = isolated_dir / "missing-fleet"
            missing_fleet.mkdir()
            res_audit_missing = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "audit-consumer-fleet.py"),
                    "--fleet-root",
                    str(missing_fleet),
                    "--json",
                ],
                cwd=str(isolated_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_audit_missing.returncode, 1)
            audit_payload = json.loads(res_audit_missing.stdout)
            self.assertFalse(audit_payload["compliant"])

            # 3. infraflow CLI subcommands work cleanly from unrelated cwd
            res_cli = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "infraflow.cli",
                    "validate",
                    "--manifest",
                    str(REPO_ROOT / "config" / "fleet-manifest.yaml"),
                    "--json",
                ],
                cwd=str(isolated_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_cli.returncode, 0, res_cli.stderr)
            self.assertTrue(json.loads(res_cli.stdout)["valid"])

            # 4. infraflow init + dry-run register work cleanly from unrelated cwd
            init_out = isolated_dir / "portable-consumer"
            res_init = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "infraflow.cli",
                    "init",
                    "-n",
                    "portable-consumer",
                    "-r",
                    "TM-threemavithana/portable-consumer",
                    "-a",
                    "aws",
                    "-o",
                    str(init_out),
                    "--json",
                ],
                cwd=str(isolated_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_init.returncode, 0, res_init.stderr)
            self.assertTrue((init_out / "infraflow.config.yaml").is_file())

    def test_07_environment_resolvers_support_env_overrides(self):
        with tempfile.TemporaryDirectory(prefix="infraflow-env-override-") as td:
            td_path = Path(td).resolve()
            mock_platform = td_path / "platform"
            (mock_platform / "policies").mkdir(parents=True)
            (mock_platform / "scripts").mkdir(parents=True)
            (mock_platform / "fixtures" / "consumers").mkdir(parents=True)
            mock_fleet = td_path / "fleet"
            mock_fleet.mkdir()

            with mock.patch.dict(
                os.environ,
                {
                    "INFRAFLOW_PLATFORM_DIR": str(mock_platform),
                    "INFRAFLOW_FLEET_ROOT": str(mock_fleet),
                    "INFRAFLOW_SCRIPTS_DIR": str(mock_platform / "scripts"),
                    "INFRAFLOW_POLICIES_DIR": str(mock_platform / "policies"),
                },
            ):
                self.assertEqual(infraflow_env.resolve_platform_dir(), mock_platform)
                self.assertEqual(infraflow_env.resolve_fleet_root(), mock_fleet)
                self.assertEqual(infraflow_env.get_scripts_dir(), mock_platform / "scripts")
                self.assertEqual(infraflow_env.get_policies_dir(), mock_platform / "policies")

            # Fallback without INFRAFLOW_FLEET_ROOT finds sibling or fixtures/consumers portably
            clean_env = {k: v for k, v in os.environ.items() if k not in {"INFRAFLOW_FLEET_ROOT", "INFRAFLOW_PLATFORM_DIR", "INFRAFLOW_REPO_ROOT"}}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                self.assertEqual(infraflow_env.resolve_fleet_root(mock_platform), mock_platform / "fixtures" / "consumers")
                (td_path / "infraflow-consumer-networking").mkdir()
                self.assertEqual(infraflow_env.resolve_fleet_root(mock_platform), td_path)
                self.assertEqual(infraflow_env.resolve_platform_dir(mock_platform), mock_platform)

            # Portable find_binary checks RUNNER_TEMP before falling back
            rt_bin = td_path / "runner_bin" / "bin" / "customtool"
            rt_bin.parent.mkdir(parents=True)
            rt_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            rt_bin.chmod(0o755)
            with mock.patch("shutil.which", return_value=None), mock.patch.dict(os.environ, {"RUNNER_TEMP": str(td_path / "runner_bin")}):
                self.assertEqual(infraflow_env.find_binary("customtool"), str(rt_bin))

    def test_08_doctor_standalone_and_commands_upgrade_drift_coverage(self):
        # Doctor standalone resource check & missing directory check
        with tempfile.TemporaryDirectory(prefix="infraflow-doc-edges-") as td:
            empty_root = Path(td)
            doc_empty = infraflow_doctor.PlatformDoctor(empty_root)
            doc_empty.is_standalone = False
            self.assertEqual(doc_empty._check_policies_and_config().status, "FAIL")
            self.assertEqual(doc_empty._check_directory_structure().status, "FAIL")

            # Fake standalone resource mode check via get_scripts_dir / get_policies_dir overrides
            doc_standalone = infraflow_doctor.PlatformDoctor(empty_root)
            doc_standalone.is_standalone = True
            with mock.patch.object(infraflow_cli, "get_scripts_dir", side_effect=RuntimeError("no pkg")):
                chk_err = doc_standalone._check_directory_structure()
                self.assertEqual(chk_err.status, "FAIL")

        # handle_drift full file output + telemetry + zero-drift failure
        with tempfile.TemporaryDirectory(prefix="infraflow-cli-drift-") as td:
            td_path = Path(td)
            out_json = td_path / "drift.json"
            out_md = td_path / "drift.md"
            out_tel = td_path / "tel.jsonl"
            rc = infraflow_cli.main([
                "drift",
                "-e", str(REPO_ROOT / "fixtures" / "drift" / "aws" / "attribute-drift" / "expected.json"),
                "-o", str(REPO_ROOT / "fixtures" / "drift" / "aws" / "attribute-drift" / "observed.json"),
                "--output-json", str(out_json),
                "--output-markdown", str(out_md),
                "--emit-telemetry",
                "--telemetry-output", str(out_tel),
                "--enforce-zero-drift",
            ])
            self.assertEqual(rc, infraflow_cli.EXIT_ERROR)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            self.assertTrue(out_tel.is_file())

        # handle_upgrade campaign creation & dry-run stage execution via CLI
        with tempfile.TemporaryDirectory(prefix="infraflow-cli-camp-") as td:
            camp_file = Path(td) / "camp.json"
            rc_c = infraflow_cli.main([
                "upgrade",
                "--create-campaign",
                "--manifest", str(REPO_ROOT / "config" / "fleet-manifest.yaml"),
                "--campaign-file", str(camp_file),
                "--json",
            ])
            self.assertEqual(rc_c, infraflow_cli.EXIT_OK)
            self.assertTrue(camp_file.is_file())

            rc_e = infraflow_cli.main([
                "upgrade",
                "--execute-stage", "canary",
                "--campaign-file", str(camp_file),
                "--fleet-root", str(REPO_ROOT / "fixtures" / "consumers"),
                "--platform-dir", str(REPO_ROOT),
                "--dry-run",
            ])
            self.assertEqual(rc_e, infraflow_cli.EXIT_OK)

    def test_09_run_azure_negative_tests_locates_platform_and_conftest_portably(self):
        script_path = REPO_ROOT / "scripts" / "run_azure_negative_tests.py"
        with tempfile.TemporaryDirectory(prefix="infraflow-azneg-") as td:
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": td,
                "INFRAFLOW_PLATFORM_DIR": str(REPO_ROOT),
            }
            conftest_path = infraflow_env.find_binary("conftest")
            if conftest_path:
                env["INFRAFLOW_CONFTEST_BIN"] = conftest_path
            res = subprocess.run(
                [sys.executable, str(script_path)],
                cwd=td,
                env=env,
                capture_output=True,
                text=True,
            )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("36/36 passed", res.stdout)


if __name__ == "__main__":
    unittest.main()
