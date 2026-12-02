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
import shutil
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

    def test_02b_cli_all_legacy_domain_exports_and_star_import(self):
        expected_legacy_exports = [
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
        ]
        all_set = set(infraflow_cli.__all__)
        for sym in expected_legacy_exports:
            self.assertIn(sym, all_set, f"Missing legacy domain symbol in infraflow.cli.__all__: {sym}")
            self.assertTrue(hasattr(infraflow_cli, sym), f"Missing attribute on infraflow.cli: {sym}")

        # Verify star import preserves the supported domain exports without stdlib pollution
        star_ns = {}
        exec("from infraflow.cli import *", star_ns)
        for sym in infraflow_cli.__all__:
            self.assertIn(sym, star_ns, f"'from infraflow.cli import *' missed __all__ symbol: {sym}")
            self.assertIs(star_ns[sym], getattr(infraflow_cli, sym))

        for stdlib_sym in ("os", "sys", "argparse", "Path"):
            self.assertNotIn(stdlib_sym, all_set)

        from infraflow.scaffold import ConsumerScaffolder as SrcScaffolder
        from infraflow.registrar import ConsumerRegistrar as SrcRegistrar
        from infraflow.locking import LocalFSDriver as SrcLocalFSDriver
        from infraflow.resources import load_packaged_script as src_load_pkg

        self.assertIs(star_ns["ConsumerScaffolder"], SrcScaffolder)
        self.assertIs(star_ns["ConsumerRegistrar"], SrcRegistrar)
        self.assertIs(star_ns["LocalFSDriver"], SrcLocalFSDriver)
        self.assertIs(star_ns["load_packaged_script"], src_load_pkg)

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

            # Fallback without INFRAFLOW_FLEET_ROOT checks sibling count consistently:
            # 0 siblings -> fixtures; 1 or 2 siblings -> siblings_partial (no fixture mix); 3 siblings -> siblings_complete
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k not in {"INFRAFLOW_FLEET_ROOT", "INFRAFLOW_PLATFORM_DIR", "INFRAFLOW_REPO_ROOT"}
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                sel_fixtures = infraflow_env.resolve_fleet_selection(mock_platform)
                self.assertEqual(sel_fixtures.source, "missing")
                for w in ("networking", "application", "data-platform"):
                    (mock_platform / "fixtures" / "consumers" / w).mkdir(parents=True)
                sel_fixtures = infraflow_env.resolve_fleet_selection(mock_platform)
                self.assertEqual(sel_fixtures.source, "fixtures")
                self.assertEqual(infraflow_env.resolve_fleet_root(mock_platform), mock_platform / "fixtures" / "consumers")

                (td_path / "infraflow-consumer-networking").mkdir()
                sel_partial = infraflow_env.resolve_fleet_selection(mock_platform)
                self.assertEqual(sel_partial.source, "siblings_partial")
                self.assertEqual(infraflow_env.resolve_fleet_root(mock_platform), td_path)
                self.assertIsNone(
                    infraflow_env.resolve_consumer_directory(
                        sel_partial, {"consumer_id": "consumer-application", "repository": "o/infraflow-consumer-application", "workload_type": "application"}
                    )
                )

                (td_path / "infraflow-consumer-application").mkdir()
                (td_path / "infraflow-consumer-data-platform").mkdir()
                sel_complete = infraflow_env.resolve_fleet_selection(mock_platform)
                self.assertEqual(sel_complete.source, "siblings_complete")
                self.assertEqual(self.assert_resolved_root(mock_platform), mock_platform)

            # Portable find_binary checks RUNNER_TEMP before falling back
            rt_bin = td_path / "runner_bin" / "bin" / "customtool"
            rt_bin.parent.mkdir(parents=True)
            rt_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            rt_bin.chmod(0o755)
            with mock.patch("shutil.which", return_value=None), mock.patch.dict(os.environ, {"RUNNER_TEMP": str(td_path / "runner_bin")}):
                self.assertEqual(infraflow_env.find_binary("customtool"), str(rt_bin))

    @staticmethod
    def assert_resolved_root(mock_platform: Path) -> Path:
        return infraflow_env.resolve_platform_dir(mock_platform)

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

    def _build_isolated_platform_sandbox(self, base_dir: Path, sibling_workloads: list[str]) -> tuple[Path, Path]:
        """Creates an isolated platform repo copy with fixtures and chosen sibling consumer clones."""
        platform_dir = base_dir / "platform-repo"
        shutil.copytree(REPO_ROOT / "config", platform_dir / "config")
        shutil.copytree(REPO_ROOT / "fixtures", platform_dir / "fixtures")
        shutil.copytree(REPO_ROOT / "scripts", platform_dir / "scripts")
        shutil.copytree(REPO_ROOT / "policies", platform_dir / "policies")
        shutil.copytree(REPO_ROOT / ".github", platform_dir / ".github")
        shutil.copytree(REPO_ROOT / "infraflow", platform_dir / "infraflow")

        repo_map = {
            "networking": "infraflow-consumer-networking",
            "application": "infraflow-consumer-application",
            "data-platform": "infraflow-consumer-data-platform",
        }
        for w in sibling_workloads:
            shutil.copytree(REPO_ROOT / "fixtures" / "consumers" / w, base_dir / repo_map[w])

        manifest_path = platform_dir / "config" / "fleet-manifest.yaml"
        return platform_dir, manifest_path

    def test_10_fleet_discovery_matrix_prevents_fixture_mixing_and_fails_closed(self):
        clean_env_base = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(REPO_ROOT),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        # Case 1: All three real sibling repositories present -> siblings_complete, all pass
        with tempfile.TemporaryDirectory(prefix="infraflow-fleet-all3-") as td:
            base = Path(td)
            plat, manifest_p = self._build_isolated_platform_sandbox(
                base, ["networking", "application", "data-platform"]
            )
            sel = infraflow_env.resolve_fleet_selection(platform_dir=plat)
            self.assertEqual(sel.source, "siblings_complete")
            self.assertEqual(sel.root.resolve(), base.resolve())

            r_audit = subprocess.run(
                [sys.executable, str(plat / "scripts" / "audit-consumer-fleet.py"), "--platform-dir", str(plat), "--json"],
                cwd=str(base),
                env=clean_env_base,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_audit.returncode, 0, r_audit.stderr)
            aud = json.loads(r_audit.stdout)
            self.assertTrue(aud["compliant"])
            for rep in aud["reports"]:
                self.assertTrue(rep["path"].startswith(str(base.resolve())))
                self.assertNotIn("fixtures", rep["path"])

        # Case 2: No sibling repositories present, all three fixtures present -> fixtures selected consistently
        with tempfile.TemporaryDirectory(prefix="infraflow-fleet-none-") as td:
            base = Path(td)
            plat, manifest_p = self._build_isolated_platform_sandbox(base, [])
            sel = infraflow_env.resolve_fleet_selection(platform_dir=plat)
            self.assertEqual(sel.source, "fixtures")
            self.assertEqual(sel.root.resolve(), (plat / "fixtures" / "consumers").resolve())

            r_plan = subprocess.run(
                [
                    sys.executable,
                    str(plat / "scripts" / "plan-fleet-upgrade.py"),
                    "--manifest", str(manifest_p),
                    "--platform-dir", str(plat),
                    "--plan",
                    "--json",
                ],
                cwd=str(base),
                env=clean_env_base,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_plan.returncode, 0, r_plan.stderr)

        # Case 3 & 4: Partial siblings (1 of 3, and 2 of 3) must NEVER substitute fixtures and must fail closed
        for partial_list, expected_missing in [
            (["networking"], ["consumer-application", "consumer-data-platform"]),
            (["networking", "application"], ["consumer-data-platform"]),
        ]:
            with self.subTest(partial=partial_list):
                with tempfile.TemporaryDirectory(prefix="infraflow-fleet-part-") as td:
                    base = Path(td)
                    plat, manifest_p = self._build_isolated_platform_sandbox(base, partial_list)

                    sel = infraflow_env.resolve_fleet_selection(platform_dir=plat)
                    self.assertEqual(sel.source, "siblings_partial")
                    self.assertEqual(sel.present_siblings, len(partial_list))

                    # Audit reports missing_local_clone & exits 1; never reads fixtures
                    r_aud = subprocess.run(
                        [sys.executable, str(plat / "scripts" / "audit-consumer-fleet.py"), "--platform-dir", str(plat), "--json"],
                        cwd=str(base),
                        env=clean_env_base,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(r_aud.returncode, 1)
                    aud_json = json.loads(r_aud.stdout)
                    self.assertFalse(aud_json["compliant"])
                    missing_reps = [r for r in aud_json["reports"] if r.get("status") == "missing_local_clone"]
                    self.assertEqual(len(missing_reps), 3 - len(partial_list))
                    for rep in aud_json["reports"]:
                        if rep.get("path"):
                            self.assertNotIn("fixtures", rep["path"])

                    # Planner --plan & --apply fail closed with missing_consumers recorded
                    r_plan = subprocess.run(
                        [
                            sys.executable,
                            str(plat / "scripts" / "plan-fleet-upgrade.py"),
                            "--manifest", str(manifest_p),
                            "--platform-dir", str(plat),
                            "--plan",
                            "--json",
                        ],
                        cwd=str(base),
                        env=clean_env_base,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(r_plan.returncode, 1)
                    plan_json = json.loads(r_plan.stdout)
                    self.assertEqual(plan_json["missing_consumers"], expected_missing)

                    r_apply = subprocess.run(
                        [
                            sys.executable,
                            str(plat / "scripts" / "plan-fleet-upgrade.py"),
                            "--manifest", str(manifest_p),
                            "--platform-dir", str(plat),
                            "--apply",
                            "--json",
                        ],
                        cwd=str(base),
                        env=clean_env_base,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(r_apply.returncode, 1)
                    self.assertFalse(json.loads(r_apply.stdout)["success"])

                    # Compliance dashboard assigns 0.0 / NON_COMPLIANT to missing consumers (zero fixture substitution)
                    r_dash_json = base / "dash.json"
                    r_dash = subprocess.run(
                        [
                            sys.executable,
                            str(plat / "scripts" / "generate-compliance-dashboard.py"),
                            "--manifest", str(manifest_p),
                            "--output-json", str(r_dash_json),
                            "--enforce-threshold", "95.0",
                        ],
                        cwd=str(base),
                        env={**clean_env_base, "INFRAFLOW_PLATFORM_DIR": str(plat)},
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(r_dash.returncode, 1)
                    dash_data = json.loads(r_dash_json.read_text(encoding="utf-8"))
                    by_cid = {c["consumer_id"]: c for c in dash_data["consumers"]}
                    for miss_cid in expected_missing:
                        self.assertFalse(by_cid[miss_cid]["exists_locally"])
                        self.assertEqual(by_cid[miss_cid]["total_score"], 0.0)
                        self.assertEqual(by_cid[miss_cid]["status"], "NON_COMPLIANT")

                    # Campaign orchestration fails closed when progressive consumer missing in siblings_partial
                    camp_spec = importlib.util.spec_from_file_location("oc_partial_test", str(plat / "scripts" / "orchestrate-campaign.py"))
                    oc_mod = importlib.util.module_from_spec(camp_spec)
                    camp_spec.loader.exec_module(oc_mod)
                    camp = oc_mod.create_campaign(manifest_path=manifest_p, target_sha="be51718f06a2662099500a710e93e6e8201b4f1c")
                    # Running with explicit partial root or None (siblings_partial) on progressive fails closed
                    ok_all, _ = oc_mod.execute_stage(
                        campaign=camp,
                        stage_name="all",
                        fleet_root=base,
                        platform_dir=plat,
                        dry_run=True,
                    )
                    self.assertFalse(ok_all)
                    self.assertEqual(camp["status"], "FAILED")

    def test_11_authoritative_env_and_explicit_fleet_root_fail_closed_when_incomplete(self):
        # Even when all 3 real siblings and all 3 fixtures exist, explicit INFRAFLOW_FLEET_ROOT or
        # explicit --fleet-root missing one consumer must report missing and never fall back to fixtures.
        with tempfile.TemporaryDirectory(prefix="infraflow-auth-root-") as td:
            base = Path(td)
            plat, manifest_p = self._build_isolated_platform_sandbox(
                base, ["networking", "application", "data-platform"]
            )
            incomplete_root = base / "incomplete-fleet"
            incomplete_root.mkdir()
            shutil.copytree(REPO_ROOT / "fixtures" / "consumers" / "networking", incomplete_root / "infraflow-consumer-networking")
            shutil.copytree(REPO_ROOT / "fixtures" / "consumers" / "application", incomplete_root / "infraflow-consumer-application")

            env_with_authoritative = {
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": str(REPO_ROOT),
                "PYTHONDONTWRITEBYTECODE": "1",
                "INFRAFLOW_FLEET_ROOT": str(incomplete_root),
                "INFRAFLOW_PLATFORM_DIR": str(plat),
            }

            # 1. Explicit INFRAFLOW_FLEET_ROOT missing data-platform -> audit, plan, apply all fail closed
            r_aud_env = subprocess.run(
                [sys.executable, str(plat / "scripts" / "audit-consumer-fleet.py"), "--platform-dir", str(plat), "--json"],
                cwd=str(base),
                env=env_with_authoritative,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_aud_env.returncode, 1)
            aud_env = json.loads(r_aud_env.stdout)
            self.assertEqual(
                [r["repository"] for r in aud_env["reports"] if r.get("status") == "missing_local_clone"],
                ["infraflow-consumer-data-platform"],
            )

            r_plan_env = subprocess.run(
                [sys.executable, str(plat / "scripts" / "plan-fleet-upgrade.py"), "--manifest", str(manifest_p), "--platform-dir", str(plat), "--plan", "--json"],
                cwd=str(base),
                env=env_with_authoritative,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_plan_env.returncode, 1)
            self.assertEqual(json.loads(r_plan_env.stdout)["missing_consumers"], ["consumer-data-platform"])

            # 2. Explicit --fleet-root overrides even a complete env/sibling root and fails closed cleanly
            r_cli_plan = subprocess.run(
                [
                    sys.executable, "-m", "infraflow.cli", "upgrade",
                    "--manifest", str(manifest_p),
                    "--fleet-root", str(incomplete_root),
                    "--platform-dir", str(plat),
                    "--plan", "--json",
                ],
                cwd=str(base),
                env={**env_with_authoritative, "INFRAFLOW_FLEET_ROOT": str(base)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_cli_plan.returncode, infraflow_cli.EXIT_ERROR)
            self.assertEqual(json.loads(r_cli_plan.stdout)["missing_consumers"], ["consumer-data-platform"])

            r_cli_apply = subprocess.run(
                [
                    sys.executable, "-m", "infraflow.cli", "upgrade",
                    "--manifest", str(manifest_p),
                    "--fleet-root", str(incomplete_root),
                    "--platform-dir", str(plat),
                    "--apply", "--stage", "progressive", "--json",
                ],
                cwd=str(base),
                env={**env_with_authoritative, "INFRAFLOW_FLEET_ROOT": str(base)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_cli_apply.returncode, infraflow_cli.EXIT_ERROR)
            self.assertFalse(json.loads(r_cli_apply.stdout)["success"])


if __name__ == "__main__":
    unittest.main()
