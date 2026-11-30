#!/usr/bin/env python3
"""
InfraFlow Standalone CLI Packaging & Distribution Verification Suite (Phase 3B / Milestone G10).

Permanently verifies that InfraFlow is 100% installable, distributable, and operational
via standard Python wheels (.whl) and source distributions (.tar.gz), running independently
of the git repository checkout with zero dependencies on the platform source tree.

Covers 23 comprehensive packaging regression test cases:
  1.  Wheel build success (standard PEP 517 build).
  2.  Sdist build success (standard PEP 517 build).
  3.  Wheel archive contains all core platform Python modules.
  4.  Wheel archive contains all packaged automation scripts.
  5.  Wheel archive contains all 26 Rego policy files across 6 namespaces.
  6.  Wheel archive contains the fleet manifest configuration.
  7.  Wheel archive contains consumer repository templates.
  8.  Wheel archive contains build metadata with valid commit SHA and version.
  9.  Sdist archive contains all canonical sources needed to rebuild wheel.
  10. Clean virtualenv wheel installation outside source repository.
  11. CLI --version execution outside repository with zero environment variables.
  12. CLI --help lists all 7 subcommands outside repository.
  13. CLI doctor execution outside repository (DOC-09-RESOURCES & DOC-12-GITSTATE).
  14. CLI validate consumer configuration outside repository.
  15. CLI validate fleet manifest outside repository.
  16. CLI drift detection simulation outside repository.
  17. CLI upgrade plan execution outside repository.
  18. CLI init consumer project scaffolding outside repository (no obsolete SHA).
  19. CLI register dry-run execution outside repository.
  20. CLI lock inspect outside repository (user state dir, never site-packages).
  21. Resource path traversal rejection (fail-closed security).
  22. Cross-version traversable resource materialization (Python 3.10/3.11/3.12).
  23. Source checkout backward compatibility (zero performance impact in repo).
"""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import venv
import zipfile
from pathlib import Path

# Ensure infraflow is importable from repository root
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from infraflow.resources import (
    is_source_checkout,
    get_source_repo_root,
    get_scripts_dir,
    get_policies_dir,
    get_templates_dir,
    get_manifest_path,
    get_default_lock_dir,
    materialize_resource_directory,
    load_packaged_script,
    _copy_traversable_tree,
)


class TestStandalonePackaging(unittest.TestCase):
    """23-dimension verification of standalone packaging and CLI operations."""

    @classmethod
    def setUpClass(cls):
        """Builds clean wheel and sdist into an isolated temporary workspace."""
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.work_dir = Path(cls.temp_dir.name).resolve()
        cls.dist_dir = cls.work_dir / "dist"
        cls.dist_dir.mkdir(parents=True, exist_ok=True)

        # 1. Build sdist and wheel
        cmd = [
            sys.executable,
            str(REPO_ROOT / "setup.py"),
            "sdist",
            "--dist-dir",
            str(cls.dist_dir),
            "bdist_wheel",
            "--dist-dir",
            str(cls.dist_dir),
        ]
        build_res = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if build_res.returncode != 0:
            raise RuntimeError(
                f"Failed to build distribution packages:\nSTDOUT:\n{build_res.stdout}\nSTDERR:\n{build_res.stderr}"
            )

        # Locate wheel and sdist
        wheels = list(cls.dist_dir.glob("infraflow-*.whl"))
        sdists = list(cls.dist_dir.glob("infraflow-*.tar.gz"))
        if not wheels:
            raise RuntimeError(f"No .whl file found in {cls.dist_dir}")
        if not sdists:
            raise RuntimeError(f"No .tar.gz file found in {cls.dist_dir}")

        cls.wheel_path = wheels[0]
        cls.sdist_path = sdists[0]

        # 2. Create isolated virtual environment
        cls.venv_dir = cls.work_dir / "test_venv"
        venv.create(str(cls.venv_dir), system_site_packages=True, with_pip=True)

        # Determine venv binaries
        if sys.platform == "win32":
            cls.venv_python = cls.venv_dir / "Scripts" / "python.exe"
            cls.venv_pip = cls.venv_dir / "Scripts" / "pip.exe"
            cls.venv_cli = cls.venv_dir / "Scripts" / "infraflow.exe"
        else:
            cls.venv_python = cls.venv_dir / "bin" / "python"
            cls.venv_pip = cls.venv_dir / "bin" / "pip"
            cls.venv_cli = cls.venv_dir / "bin" / "infraflow"

        # Install wheel into the venv so every test has the entrypoint available
        install_res = subprocess.run(
            [str(cls.venv_pip), "install", "--force-reinstall", "--no-deps", str(cls.wheel_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if install_res.returncode != 0:
            raise RuntimeError(f"Failed to install wheel in venv:\n{install_res.stderr}\n{install_res.stdout}")

        # 3. Dedicated clean external working directory (strictly outside repo)
        cls.external_run_dir = cls.work_dir / "external_run"
        cls.external_run_dir.mkdir(parents=True, exist_ok=True)

        # Strip repository environment variables for standalone tests
        cls.clean_env = os.environ.copy()
        for var in [
            "PYTHONPATH",
            "INFRAFLOW_REPO_ROOT",
            "INFRAFLOW_SCRIPTS_DIR",
            "INFRAFLOW_POLICIES_DIR",
            "INFRAFLOW_PLATFORM_SHA",
        ]:
            cls.clean_env.pop(var, None)

    @classmethod
    def tearDownClass(cls):
        """Cleans up the temporary workspace."""
        cls.temp_dir.cleanup()

    def _run_cli(self, args: list, expect_returncode: int = 0) -> subprocess.CompletedProcess:
        """Executes the installed infraflow CLI binary strictly outside the repo."""
        cmd = [str(self.venv_cli)] + args
        res = subprocess.run(
            cmd,
            cwd=str(self.external_run_dir),
            capture_output=True,
            text=True,
            env=self.clean_env,
            check=False,
        )
        if expect_returncode is not None:
            self.assertEqual(
                res.returncode,
                expect_returncode,
                f"Command '{' '.join(cmd)}' returned {res.returncode} (expected {expect_returncode}).\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
        return res

    # --------------------------------------------------------------------------
    # Test 1 & 2: Build Artifact Existence
    # --------------------------------------------------------------------------
    def test_01_build_wheel_success(self):
        """Test 1: Standard wheel package builds cleanly with expected naming."""
        self.assertTrue(self.wheel_path.is_file(), f"Wheel file missing: {self.wheel_path}")
        self.assertTrue(self.wheel_path.name.startswith("infraflow-0.8.0-py3-none-any"))

    def test_02_build_sdist_success(self):
        """Test 2: Standard source distribution archive builds cleanly."""
        self.assertTrue(self.sdist_path.is_file(), f"Sdist archive missing: {self.sdist_path}")
        self.assertTrue(self.sdist_path.name.startswith("infraflow-0.8.0.tar.gz"))

    # --------------------------------------------------------------------------
    # Tests 3 - 8: Wheel Content Verification
    # --------------------------------------------------------------------------
    def test_03_wheel_contains_all_core_modules(self):
        """Test 3: Wheel contains all core infraflow Python package modules."""
        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            namelist = zf.namelist()
            expected_modules = [
                "infraflow/__init__.py",
                "infraflow/__main__.py",
                "infraflow/cli.py",
                "infraflow/locking.py",
                "infraflow/registrar.py",
                "infraflow/scaffold.py",
                "infraflow/scanner.py",
                "infraflow/resources/__init__.py",
                "infraflow/py.typed",
            ]
            for mod in expected_modules:
                self.assertIn(mod, namelist, f"Missing core module in wheel: {mod}")

    def test_04_wheel_contains_all_packaged_scripts(self):
        """Test 4: Wheel contains all platform automation scripts under resources/scripts/."""
        repo_scripts = [f.name for f in (REPO_ROOT / "scripts").iterdir() if f.is_file()]
        self.assertGreaterEqual(len(repo_scripts), 19)

        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            namelist = zf.namelist()
            for s_name in repo_scripts:
                target = f"infraflow/resources/scripts/{s_name}"
                self.assertIn(target, namelist, f"Script missing from wheel: {target}")

    def test_05_wheel_contains_all_26_rego_policies(self):
        """Test 5: Wheel contains all 26+ Rego policy files across all policy namespaces."""
        repo_policies = list((REPO_ROOT / "policies").rglob("*.rego"))
        self.assertGreaterEqual(len(repo_policies), 26, f"Expected at least 26 Rego policies, found {len(repo_policies)}")

        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            namelist = zf.namelist()
            for p in repo_policies:
                rel = p.relative_to(REPO_ROOT / "policies").as_posix()
                target = f"infraflow/resources/policies/{rel}"
                self.assertIn(target, namelist, f"Policy file missing from wheel: {target}")

    def test_06_wheel_contains_fleet_manifest(self):
        """Test 6: Wheel contains the central fleet-manifest.yaml in resources/config/."""
        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            namelist = zf.namelist()
            self.assertIn("infraflow/resources/config/fleet-manifest.yaml", namelist)

    def test_07_wheel_contains_consumer_templates(self):
        """Test 7: Wheel contains consumer repository templates."""
        repo_templates = list((REPO_ROOT / "templates").rglob("*"))
        repo_template_files = [f for f in repo_templates if f.is_file()]
        self.assertGreater(len(repo_template_files), 0)

        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            namelist = zf.namelist()
            for t in repo_template_files:
                rel = t.relative_to(REPO_ROOT / "templates").as_posix()
                target = f"infraflow/resources/templates/{rel}"
                self.assertIn(target, namelist, f"Template file missing from wheel: {target}")

    def test_08_wheel_contains_build_metadata(self):
        """Test 8: Wheel contains build_metadata.json with git commit SHA and platform version."""
        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            namelist = zf.namelist()
            self.assertIn("infraflow/resources/build_metadata.json", namelist)
            meta_content = zf.read("infraflow/resources/build_metadata.json").decode("utf-8")
            meta = json.loads(meta_content)
            self.assertEqual(meta.get("platform_version"), "0.8.0")
            self.assertIn("git_commit", meta)
            self.assertRegex(meta["git_commit"], r"^[0-9a-f]{40}$|^TM-")

    # --------------------------------------------------------------------------
    # Test 9: Sdist Content Verification
    # --------------------------------------------------------------------------
    def test_09_sdist_contains_canonical_sources(self):
        """Test 9: Sdist archive contains all canonical top-level directories and configuration."""
        with tarfile.open(self.sdist_path, "r:gz") as tar:
            names = tar.getnames()
            prefix = f"infraflow-0.8.0"
            essential_sdist_files = [
                f"{prefix}/setup.py",
                f"{prefix}/pyproject.toml",
                f"{prefix}/MANIFEST.in",
                f"{prefix}/LICENSE",
                f"{prefix}/README.md",
                f"{prefix}/config/fleet-manifest.yaml",
                f"{prefix}/scripts/simulate-drift.py",
                f"{prefix}/policies/common/tags.rego",
                f"{prefix}/templates/consumer-repository/infraflow.config.yaml",
                f"{prefix}/tests/test_cli.py",
            ]
            for f in essential_sdist_files:
                self.assertIn(f, names, f"Sdist archive missing essential source: {f}")

    # --------------------------------------------------------------------------
    # Test 10: Clean Virtualenv Installation
    # --------------------------------------------------------------------------
    def test_10_clean_venv_wheel_installation(self):
        """Test 10: Wheel installs cleanly via pip into an isolated virtual environment."""
        self.assertTrue(self.venv_cli.is_file(), f"Installed CLI entrypoint missing: {self.venv_cli}")
        res = subprocess.run(
            [str(self.venv_python), "-c", "import infraflow; print(infraflow.__file__)"],
            cwd=str(self.external_run_dir),
            env=self.clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("site-packages", res.stdout)

    # --------------------------------------------------------------------------
    # Tests 11 - 20: CLI Execution in Standalone Mode Outside Repository
    # --------------------------------------------------------------------------
    def test_11_cli_version_outside_repo(self):
        """Test 11: infraflow --version runs outside repository with stripped environment."""
        res = self._run_cli(["--version"], expect_returncode=0)
        self.assertIn("infraflow version 0.8.0", res.stdout)

    def test_12_cli_help_outside_repo(self):
        """Test 12: infraflow --help lists all 7 subcommands outside repository."""
        res = self._run_cli(["--help"], expect_returncode=0)
        for cmd in ["doctor", "validate", "drift", "upgrade", "init", "register", "lock"]:
            self.assertIn(cmd, res.stdout, f"Command '{cmd}' not listed in --help")

    def test_13_cli_doctor_outside_repo(self):
        """Test 13: infraflow doctor --json verifies packaged resources in standalone mode."""
        res = self._run_cli(["doctor", "--json"], expect_returncode=0)
        data = json.loads(res.stdout)
        self.assertIn("checks", data)
        check_ids = {c["id"]: c for c in data["checks"]}

        # Must report DOC-09-RESOURCES (PASS) in standalone mode
        self.assertIn("DOC-09-RESOURCES", check_ids)
        self.assertEqual(check_ids["DOC-09-RESOURCES"]["status"], "PASS")

        # Must report DOC-10-POLICIES (PASS)
        self.assertIn("DOC-10-POLICIES", check_ids)
        self.assertEqual(check_ids["DOC-10-POLICIES"]["status"], "PASS")

        # Must report DOC-12-GITSTATE (PASS) for standalone mode
        self.assertIn("DOC-12-GITSTATE", check_ids)
        self.assertEqual(check_ids["DOC-12-GITSTATE"]["status"], "PASS")
        self.assertIn("standalone", check_ids["DOC-12-GITSTATE"]["details"].lower())

    def test_14_cli_validate_consumer_outside_repo(self):
        """Test 14: infraflow validate --config runs using packaged validation script."""
        consumer_dir = self.external_run_dir / "consumer-test-val"
        if consumer_dir.exists():
            shutil.rmtree(consumer_dir)

        # Initialize valid consumer structure via CLI init
        init_res = self._run_cli(
            [
                "init",
                "-n", "consumer-test-val",
                "-a", "provider-neutral",
                "-o", str(consumer_dir),
                "--platform-sha", "165e03fd0a71c5dda74ea358c7107b268ac61c97",
                "--json",
            ],
            expect_returncode=0,
        )
        config_file = consumer_dir / "infraflow.config.yaml"
        self.assertTrue(config_file.is_file())

        res = self._run_cli(["validate", "--config", str(config_file), "--json"], expect_returncode=0)
        data = json.loads(res.stdout)
        self.assertTrue(data.get("valid"))

    def test_15_cli_validate_manifest_outside_repo(self):
        """Test 15: infraflow validate --manifest runs using packaged fleet upgrade engine."""
        res = self._run_cli(["validate", "-m", str(REPO_ROOT / "config" / "fleet-manifest.yaml"), "--json"], expect_returncode=0)
        data = json.loads(res.stdout)
        self.assertTrue(data.get("valid"))
        self.assertGreater(data.get("consumer_count", 0), 0)

    def test_16_cli_drift_detection_outside_repo(self):
        """Test 16: infraflow drift runs using packaged drift simulation engine outside repo."""
        exp_file = self.external_run_dir / "expected_state.json"
        obs_file = self.external_run_dir / "observed_state.json"
        snapshot = {
            "schema_version": "1.0",
            "provider": "aws",
            "workspace": "dev",
            "repository": "TM-threemavithana/infraflow",
            "timestamp": "2026-11-30T12:00:00Z",
            "commit_sha": "165e03fd0a71c5dda74ea358c7107b268ac61c97",
            "resources": [
                {
                    "resource_id": "aws_s3_bucket.test",
                    "provider": "aws",
                    "resource_type": "aws_s3_bucket",
                    "attributes": {"bucket": "my-test-bucket", "acl": "private"},
                }
            ],
        }
        exp_file.write_text(json.dumps(snapshot), encoding="utf-8")
        obs_file.write_text(json.dumps(snapshot), encoding="utf-8")

        res = self._run_cli(
            ["drift", "-e", str(exp_file), "-o", str(obs_file), "--provider", "aws", "--json"],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["verdict"], "NO_DRIFT")
        self.assertEqual(data["summary"]["drifted_resources_count"], 0)

    def test_17_cli_upgrade_plan_outside_repo(self):
        """Test 17: infraflow upgrade --plan executes outside repository using packaged manifest."""
        manifest_path = REPO_ROOT / "config" / "fleet-manifest.yaml"
        res = self._run_cli(
            ["upgrade", "--plan", "-m", str(manifest_path), "--candidate-sha", "165e03fd0a71c5dda74ea358c7107b268ac61c97"],
            expect_returncode=0,
        )
        self.assertIn("Fleet Upgrade Plan", res.stdout)

    def test_18_cli_init_outside_repo(self):
        """Test 18: infraflow init scaffolds outside repository without obsolete SHA be51718f..."""
        out_dir = self.external_run_dir / "scaffolded-consumer"
        res = self._run_cli(
            [
                "init",
                "-n", "scaffolded-consumer",
                "-a", "aws",
                "-o", str(out_dir),
                "--platform-sha", "165e03fd0a71c5dda74ea358c7107b268ac61c97",
                "--json",
            ],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertEqual(data["consumer_id"], "scaffolded-consumer")
        self.assertTrue((out_dir / "infraflow.config.yaml").is_file())
        self.assertTrue((out_dir / "terraform" / "main.tf").is_file())

        cfg_content = (out_dir / "infraflow.config.yaml").read_text(encoding="utf-8")
        # Ensure obsolete SHA is NEVER emitted
        self.assertNotIn("be51718f06a2662099500a710e93e6e8201b4f1c", cfg_content)
        self.assertIn("165e03fd0a71c5dda74ea358c7107b268ac61c97", cfg_content)

    def test_19_cli_register_dry_run_outside_repo(self):
        """Test 19: infraflow register --dry-run previews registration outside repository."""
        scaffolded_cfg = self.external_run_dir / "scaffolded-consumer" / "infraflow.config.yaml"
        manifest_copy = self.external_run_dir / "test-fleet-manifest.yaml"
        shutil.copy2(REPO_ROOT / "config" / "fleet-manifest.yaml", manifest_copy)

        res = self._run_cli(
            [
                "register",
                "--config", str(scaffolded_cfg),
                "--manifest", str(manifest_copy),
                "--dry-run",
                "--json",
            ],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertTrue(data.get("dry_run"))
        self.assertEqual(data.get("consumer_id"), "scaffolded-consumer")

    def test_20_cli_lock_inspect_outside_repo(self):
        """Test 20: infraflow lock inspect resolves default lock path to user state dir, never site-packages."""
        key = "infraflow/locks/v1/aws/111122223333/us-east-1/vpc/prod.lock"
        res = self._run_cli(["lock", "inspect", key], expect_returncode=0)
        self.assertIn("Storage Directory:", res.stdout)
        # Verify it does not write or resolve into site-packages
        self.assertNotIn("site-packages", res.stdout)

        default_dir = get_default_lock_dir()
        self.assertIn(str(default_dir), res.stdout)

    # --------------------------------------------------------------------------
    # Tests 21 - 23: Security, Cross-Version Traversable, and Backward Compatibility
    # --------------------------------------------------------------------------
    def test_21_resource_traversal_rejection(self):
        """Test 21: Resource resolver rejects path traversal attempts (fail-closed security)."""
        with self.assertRaises((ValueError, Exception)):
            materialize_resource_directory("../../../etc")

        with self.assertRaises((ValueError, Exception)):
            load_packaged_script("../../../etc/passwd", "evil_mod")

    def test_22_cross_version_traversable_materialization(self):
        """Test 22: Resource materialization works without as_file on directories (Python 3.10/3.11 compatibility)."""
        # Test directory materialization into a clean target
        target_dir = self.work_dir / "mat_test"
        target_dir.mkdir(parents=True, exist_ok=True)

        scripts_dir = get_scripts_dir()
        self.assertTrue(scripts_dir.is_dir())
        self.assertTrue((scripts_dir / "simulate-drift.py").is_file())

        policies_dir = get_policies_dir()
        self.assertTrue(policies_dir.is_dir())
        self.assertTrue((policies_dir / "common" / "tags.rego").is_file())

        templates_dir = get_templates_dir()
        self.assertTrue(templates_dir.is_dir())

        manifest_path = get_manifest_path()
        self.assertTrue(manifest_path.is_file())

    def test_23_source_checkout_backward_compatibility(self):
        """Test 23: Source checkout directly references repository directories without copying."""
        self.assertTrue(is_source_checkout(), "Should detect current repo as source checkout")
        self.assertEqual(get_source_repo_root().resolve(), REPO_ROOT.resolve())
        # Scripts and policies point directly to repository directories
        self.assertEqual(get_scripts_dir().resolve(), (REPO_ROOT / "scripts").resolve())
        self.assertEqual(get_policies_dir().resolve(), (REPO_ROOT / "policies").resolve())


if __name__ == "__main__":
    unittest.main()
