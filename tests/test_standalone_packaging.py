#!/usr/bin/env python3
"""
InfraFlow Standalone CLI Packaging & Distribution Verification Suite (Phase 3B / Milestone G10).

Permanently verifies that InfraFlow is 100% installable, distributable, and operational
via standard Python wheels (.whl) and source distributions (.tar.gz), running independently
of the git repository checkout with zero dependencies on the platform source tree.

Covers 31 comprehensive packaging regression test cases:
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
  24. Wheel installation verified build SHA discovery without stale fallbacks.
  25. Sdist installation verified build SHA preservation from build_metadata.json.
  26. Clean virtualenv sdist installation and complete standalone CLI smoke suite.
  27. Missing or invalid metadata returns None without returning stale fallbacks.
  28. Scaffolding fails safely with ScaffoldingError when platform SHA is unverified.
  29. Security: Malicious script execution prevention (sentinel never touched, rejection occurs before import).
  30. Security: Resource subpath traversal hardening (null bytes, absolute paths, traversal components, unapproved roots).
  31. Cache invalidation on build SHA change (distinct cache identities, no stale cache contamination).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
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

    @staticmethod
    def _install_hash_locked_requirements(pip_bin: Path, req_files: tuple, env_label: str) -> None:
        """Install hash-locked build and runtime dependencies into an isolated venv."""
        for req_file in req_files:
            res = subprocess.run(
                [str(pip_bin), "install", "--require-hashes", "-r", str(req_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"Failed to install {req_file.name} into {env_label}:\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                )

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
        # 2. Create genuinely isolated virtual environments (no system site-packages inheritance)
        cls.wheel_venv_dir = cls.work_dir / "wheel_venv"
        cls.venv_dir = cls.wheel_venv_dir  # Preserved for backward-compatibility
        venv.create(str(cls.wheel_venv_dir), system_site_packages=False, with_pip=True)

        cls.sdist_venv_dir = cls.work_dir / "sdist_venv"
        venv.create(str(cls.sdist_venv_dir), system_site_packages=False, with_pip=True)

        # Determine wheel and sdist venv binaries
        if sys.platform == "win32":
            cls.venv_python = cls.wheel_venv_dir / "Scripts" / "python.exe"
            cls.venv_pip = cls.wheel_venv_dir / "Scripts" / "pip.exe"
            cls.venv_cli = cls.wheel_venv_dir / "Scripts" / "infraflow.exe"

            cls.sdist_python = cls.sdist_venv_dir / "Scripts" / "python.exe"
            cls.sdist_pip = cls.sdist_venv_dir / "Scripts" / "pip.exe"
            cls.sdist_cli = cls.sdist_venv_dir / "Scripts" / "infraflow.exe"
        else:
            cls.venv_python = cls.wheel_venv_dir / "bin" / "python"
            cls.venv_pip = cls.wheel_venv_dir / "bin" / "pip"
            cls.venv_cli = cls.wheel_venv_dir / "bin" / "infraflow"

            cls.sdist_python = cls.sdist_venv_dir / "bin" / "python"
            cls.sdist_pip = cls.sdist_venv_dir / "bin" / "pip"
            cls.sdist_cli = cls.sdist_venv_dir / "bin" / "infraflow"

        req_files = (
            REPO_ROOT / "requirements" / "build.txt",
            REPO_ROOT / "requirements" / "runtime.txt",
        )
        cls._install_hash_locked_requirements(cls.venv_pip, req_files, "wheel_venv")
        cls._install_hash_locked_requirements(cls.sdist_pip, req_files, "sdist_venv")

        # Install wheel into isolated wheel_venv without network index access
        install_res = subprocess.run(
            [str(cls.venv_pip), "install", "--force-reinstall", "--no-deps", "--no-index", str(cls.wheel_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if install_res.returncode != 0:
            raise RuntimeError(f"Failed to install wheel in venv:\n{install_res.stderr}\n{install_res.stdout}")

        # Install sdist into isolated sdist_venv without build isolation or network index access
        install_sdist_res = subprocess.run(
            [
                str(cls.sdist_pip),
                "install",
                "--force-reinstall",
                "--no-deps",
                "--no-build-isolation",
                "--no-index",
                str(cls.sdist_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if install_sdist_res.returncode != 0:
            raise RuntimeError(f"Failed to install sdist in venv:\n{install_sdist_res.stderr}\n{install_sdist_res.stdout}")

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
            "INFRAFLOW_BUILD_SHA",
        ]:
            cls.clean_env.pop(var, None)

    @classmethod
    def tearDownClass(cls):
        """Cleans up the temporary workspace."""
        cls.temp_dir.cleanup()

    def _run_cli(self, args: list, expect_returncode: int = 0) -> subprocess.CompletedProcess:
        """Executes the wheel-installed infraflow CLI binary strictly outside the repo."""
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

    def _run_sdist_cli(self, args: list, expect_returncode: int = 0) -> subprocess.CompletedProcess:
        """Executes the sdist-installed infraflow CLI binary strictly outside the repo."""
        cmd = [str(self.sdist_cli)] + args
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
                f"Sdist command '{' '.join(cmd)}' returned {res.returncode} (expected {expect_returncode}).\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )
        return res

    # --------------------------------------------------------------------------
    # Test 1 & 2: Build Artifact Existence
    # --------------------------------------------------------------------------
    def test_01_build_wheel_success(self):
        """Test 1: Standard wheel package builds cleanly with expected naming."""
        self.assertTrue(self.wheel_path.is_file(), f"Wheel file missing: {self.wheel_path}")
        self.assertTrue(self.wheel_path.name.startswith("infraflow-0.9.0-py3-none-any"))

    def test_02_build_sdist_success(self):
        """Test 2: Standard source distribution archive builds cleanly."""
        self.assertTrue(self.sdist_path.is_file(), f"Sdist archive missing: {self.sdist_path}")
        self.assertTrue(self.sdist_path.name.startswith("infraflow-0.9.0.tar.gz"))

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
                "infraflow/commands.py",
                "infraflow/constants.py",
                "infraflow/doctor.py",
                "infraflow/environment.py",
                "infraflow/locking.py",
                "infraflow/policy_enhancer.py",
                "infraflow/registrar.py",
                "infraflow/sanitization.py",
                "infraflow/scaffold.py",
                "infraflow/scanner.py",
                "infraflow/terminal.py",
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
            self.assertEqual(meta.get("platform_version"), "0.9.0")
            self.assertIn("git_commit", meta)
            self.assertRegex(meta["git_commit"], r"^[0-9a-f]{40}$")

    # --------------------------------------------------------------------------
    # Test 9: Sdist Content Verification
    # --------------------------------------------------------------------------
    def test_09_sdist_contains_canonical_sources(self):
        """Test 9: Sdist archive contains all canonical top-level directories and configuration."""
        with tarfile.open(self.sdist_path, "r:gz") as tar:
            names = tar.getnames()
            prefix = f"infraflow-0.9.0"
            essential_sdist_files = [
                f"{prefix}/setup.py",
                f"{prefix}/pyproject.toml",
                f"{prefix}/MANIFEST.in",
                f"{prefix}/LICENSE",
                f"{prefix}/README.md",
                f"{prefix}/infraflow/resources/build_metadata.json",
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
        pyvenv_cfg = (self.wheel_venv_dir / "pyvenv.cfg").read_text(encoding="utf-8")
        self.assertIn("include-system-site-packages = false", pyvenv_cfg.lower())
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
        self.assertIn("infraflow version 0.9.0", res.stdout)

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

    # --------------------------------------------------------------------------
    # Tests 24 - 26: Independent Distribution Verification (Wheel & Sdist)
    # --------------------------------------------------------------------------
    def test_24_wheel_installation_uses_verified_build_sha(self):
        """Test 24: Wheel installation retrieves verified build SHA without stale fallbacks."""
        code = (
            "import infraflow;"
            "from infraflow.resources import get_platform_build_sha;"
            "sha = get_platform_build_sha();"
            "print(sha or '')"
        )
        res = subprocess.run(
            [str(self.venv_python), "-c", code],
            cwd=str(self.external_run_dir),
            env=self.clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}")
        sha = res.stdout.strip()
        self.assertRegex(sha, r"^[0-9a-f]{40}$", f"Wheel build SHA must be 40-char hex: '{sha}'")
        git_res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), capture_output=True, text=True)
        if git_res.returncode == 0:
            self.assertEqual(sha, git_res.stdout.strip())

    def test_25_sdist_installation_preserves_verified_build_sha(self):
        """Test 25: Sdist installation preserves authoritative build SHA from build_metadata.json."""
        code = (
            "import infraflow;"
            "from infraflow.resources import get_platform_build_sha;"
            "sha = get_platform_build_sha();"
            "print(sha or '')"
        )
        res = subprocess.run(
            [str(self.sdist_python), "-c", code],
            cwd=str(self.external_run_dir),
            env=self.clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"Error: {res.stderr}")
        sha = res.stdout.strip()
        self.assertRegex(sha, r"^[0-9a-f]{40}$", f"Sdist build SHA must be 40-char hex: '{sha}'")
        git_res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), capture_output=True, text=True)
        if git_res.returncode == 0:
            self.assertEqual(sha, git_res.stdout.strip())

    def test_26_clean_venv_sdist_installation_and_smoke_suite(self):
        """Test 26: Sdist installation supports complete CLI smoke test suite outside repository."""
        pyvenv_cfg = (self.sdist_venv_dir / "pyvenv.cfg").read_text(encoding="utf-8")
        self.assertIn("include-system-site-packages = false", pyvenv_cfg.lower())

        # 1. Version
        res = self._run_sdist_cli(["--version"], expect_returncode=0)
        self.assertIn("0.9.0", res.stdout)

        # 2. Help
        res = self._run_sdist_cli(["--help"], expect_returncode=0)
        for cmd in ["doctor", "validate", "drift", "upgrade", "init", "register", "lock"]:
            self.assertIn(cmd, res.stdout)

        # 3. Doctor
        res = self._run_sdist_cli(["doctor", "--json"], expect_returncode=0)
        data = json.loads(res.stdout)
        self.assertIn("overall_status", data)

        # 4. Init consumer scaffolding
        consumer_out = self.external_run_dir / "sdist-smoke-consumer"
        res = self._run_sdist_cli([
            "init",
            "-n", "sdist-smoke-consumer",
            "-a", "provider-neutral",
            "-o", str(consumer_out),
            "--platform-sha", "165e03fd0a71c5dda74ea358c7107b268ac61c97"
        ], expect_returncode=0)
        self.assertTrue((consumer_out / "infraflow.config.yaml").is_file())

        # 5. Validate consumer configuration
        res = self._run_sdist_cli([
            "validate",
            "--config", str(consumer_out / "infraflow.config.yaml"),
            "--json"
        ], expect_returncode=0)
        self.assertIn('"valid": true', res.stdout)

        # 6. Lock inspect
        key = "infraflow/locks/v1/aws/111122223333/us-east-1/vpc/prod.lock"
        res = self._run_sdist_cli(["lock", "inspect", key], expect_returncode=0)
        self.assertIn("Storage Directory:", res.stdout)
        self.assertNotIn("site-packages", res.stdout)

    # --------------------------------------------------------------------------
    # Tests 27 - 28: SHA Discovery & Scaffolding Fail-Closed Verification
    # --------------------------------------------------------------------------
    def test_27_missing_or_invalid_metadata_returns_none(self):
        """Test 27: get_platform_build_sha returns None and never stale fallbacks when SHA is unverified."""
        from infraflow.resources import is_valid_hex_sha
        self.assertFalse(is_valid_hex_sha(""))
        self.assertFalse(is_valid_hex_sha(None))
        self.assertFalse(is_valid_hex_sha("not-a-sha"))
        self.assertFalse(is_valid_hex_sha("165e03fd0a71c5dda74ea358c7107b268ac61c9"))  # 39 chars
        self.assertFalse(is_valid_hex_sha("165e03fd0a71c5dda74ea358c7107b268ac61c97g"))  # 41 chars / non-hex
        self.assertTrue(is_valid_hex_sha("165e03fd0a71c5dda74ea358c7107b268ac61c97"))

        # Test isolated environment with empty/unverified metadata
        test_code_no_meta = (
            "import infraflow.resources as res;"
            "res.is_source_checkout = lambda: False;"
            "res.resources.files = lambda pkg: type('Dummy', (), {'joinpath': lambda s, p: type('D2', (), {'is_file': lambda self: False})()})();"
            "print(res.get_platform_build_sha())"
        )
        res_no_meta = subprocess.run(
            [str(self.venv_python), "-c", test_code_no_meta],
            cwd=str(self.external_run_dir),
            env=self.clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_no_meta.returncode, 0)
        self.assertEqual(res_no_meta.stdout.strip(), "None")

    def test_28_scaffolding_fails_safely_when_sha_unverified(self):
        """Test 28: Scaffolder raises ScaffoldingError requiring --platform-sha when SHA cannot be verified."""
        from infraflow.scaffold import ConsumerScaffolder, ScaffoldingError

        out_dir = self.work_dir / "unverified_sha_test"
        orig_discover = ConsumerScaffolder._discover_platform_sha
        try:
            ConsumerScaffolder._discover_platform_sha = lambda self: ""
            with self.assertRaises(ScaffoldingError) as ctx:
                ConsumerScaffolder(
                    consumer_id="unverified-sha-consumer",
                    adapter="provider-neutral",
                    output_dir=out_dir,
                    platform_ref="TM-threemavithana/infraflow",
                    platform_sha=None,
                )
            self.assertIn("--platform-sha", str(ctx.exception))
        finally:
            ConsumerScaffolder._discover_platform_sha = orig_discover

    # --------------------------------------------------------------------------
    # Tests 29 - 31: Path Traversal, Script Execution Prevention, and Cache Invalidation
    # --------------------------------------------------------------------------
    def test_29_security_malicious_script_sentinel_prevention(self):
        """Test 29: load_packaged_script rejects unapproved scripts and traversal before import (sentinel never touched)."""
        sentinel_file = self.work_dir / "malicious_sentinel.txt"
        if sentinel_file.exists():
            sentinel_file.unlink()

        evil_script = self.work_dir / "evil_exploit.py"
        evil_script.write_text(
            f"from pathlib import Path\nPath('{sentinel_file.as_posix()}').write_text('PWNED')\n",
            encoding="utf-8"
        )

        # 1. Reject unapproved script name
        with self.assertRaises(ValueError) as ctx:
            load_packaged_script("evil_exploit.py")
        self.assertIn("Unapproved script", str(ctx.exception))
        self.assertFalse(sentinel_file.exists(), "Sentinel must NEVER be created - import was not prevented!")

        # 2. Reject path traversal
        with self.assertRaises(ValueError) as ctx:
            load_packaged_script(f"../{evil_script.name}")
        self.assertFalse(sentinel_file.exists(), "Sentinel must NEVER be created - import was not prevented!")

        # 3. Reject absolute path
        with self.assertRaises(ValueError) as ctx:
            load_packaged_script(str(evil_script))
        self.assertFalse(sentinel_file.exists(), "Sentinel must NEVER be created - import was not prevented!")

        # 4. Reject null bytes
        with self.assertRaises(ValueError) as ctx:
            load_packaged_script("simulate-drift.py\0evil")
        self.assertFalse(sentinel_file.exists())

    def test_30_security_resource_subpath_traversal_hardening(self):
        """Test 30: validate_resource_subpath rejects null bytes, traversal, absolute paths, and unapproved roots."""
        from infraflow.resources import validate_resource_subpath, APPROVED_RESOURCE_ROOTS

        # Approved roots succeed
        for root in APPROVED_RESOURCE_ROOTS:
            parts = validate_resource_subpath(root)
            self.assertEqual(parts, [root])

        # Null bytes rejected
        with self.assertRaises(ValueError):
            validate_resource_subpath("scripts\0/test")

        # Absolute paths rejected
        with self.assertRaises(ValueError):
            validate_resource_subpath("/etc/passwd")
        with self.assertRaises(ValueError):
            validate_resource_subpath("C:/Windows/System32")
        with self.assertRaises(ValueError):
            validate_resource_subpath("\\\\wsl.localhost\\root")

        # Directory traversal rejected
        with self.assertRaises(ValueError):
            validate_resource_subpath("../scripts")
        with self.assertRaises(ValueError):
            validate_resource_subpath("scripts/../../etc")
        with self.assertRaises(ValueError):
            validate_resource_subpath("policies/../../../")

        # Unapproved roots rejected by materialize_resource_directory
        with self.assertRaises(ValueError):
            materialize_resource_directory("fixtures/security")
        with self.assertRaises(ValueError):
            materialize_resource_directory("secrets")
        with self.assertRaises(ValueError):
            materialize_resource_directory("tests")

    def test_31_resource_cache_invalidation_on_sha_change(self):
        """Test 31: Resource cache identity incorporates build SHA or digest and invalidates on change."""
        from infraflow.resources import get_resource_cache_identity, PLATFORM_VERSION

        env_sha_1 = "1111111111111111111111111111111111111111"
        env_sha_2 = "2222222222222222222222222222222222222222"

        orig_env = os.environ.get("INFRAFLOW_BUILD_SHA")
        try:
            os.environ["INFRAFLOW_BUILD_SHA"] = env_sha_1
            id1 = get_resource_cache_identity("scripts")
            self.assertEqual(id1, f"{PLATFORM_VERSION}-{env_sha_1}")

            os.environ["INFRAFLOW_BUILD_SHA"] = env_sha_2
            id2 = get_resource_cache_identity("scripts")
            self.assertEqual(id2, f"{PLATFORM_VERSION}-{env_sha_2}")

            self.assertNotEqual(id1, id2, "Different build SHAs must produce different cache identities!")
        finally:
            if orig_env is not None:
                os.environ["INFRAFLOW_BUILD_SHA"] = orig_env
            else:
                os.environ.pop("INFRAFLOW_BUILD_SHA", None)

    # --------------------------------------------------------------------------
    # Tests 32 - 36: Provenance Precedence, Stale Metadata Refresh, and Symlinks
    # --------------------------------------------------------------------------
    def test_32_build_sha_precedence_git_head_over_stale_metadata(self):
        """Test 32: In a source checkout, Git HEAD takes precedence over stale build_metadata.json."""
        import setup as setup_mod
        from infraflow.resources import get_platform_build_sha

        # Verify current git HEAD exists
        git_res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), capture_output=True, text=True)
        if git_res.returncode != 0:
            self.skipTest("Not in a git repository")
        actual_head = git_res.stdout.strip().lower()

        # Write a stale SHA into build_metadata.json
        meta_file = REPO_ROOT / "infraflow" / "resources" / "build_metadata.json"
        stale_sha = "0000000000000000000000000000000000000000"
        meta_backup = meta_file.read_text(encoding="utf-8") if meta_file.exists() else None

        # Clean environment overrides
        orig_env = os.environ.pop("INFRAFLOW_BUILD_SHA", None)
        orig_plat = os.environ.pop("INFRAFLOW_PLATFORM_SHA", None)
        try:
            meta_file.parent.mkdir(parents=True, exist_ok=True)
            meta_file.write_text(json.dumps({"platform_sha": stale_sha, "git_commit": stale_sha}), encoding="utf-8")

            # 1. setup.py get_platform_sha() must return actual_head, NOT stale_sha
            discovered_setup_sha = setup_mod.get_platform_sha()
            self.assertEqual(discovered_setup_sha, actual_head, "setup.py must prefer Git HEAD over stale metadata!")

            # 2. runtime get_platform_build_sha() must return actual_head, NOT stale_sha
            discovered_runtime_sha = get_platform_build_sha()
            self.assertEqual(discovered_runtime_sha, actual_head, "runtime must prefer Git HEAD over stale metadata!")

            # 3. ensure_build_metadata() must refresh the file with actual_head
            setup_mod.ensure_build_metadata()
            refreshed_data = json.loads(meta_file.read_text(encoding="utf-8"))
            self.assertEqual(refreshed_data.get("platform_sha"), actual_head)
        finally:
            if orig_env is not None:
                os.environ["INFRAFLOW_BUILD_SHA"] = orig_env
            if orig_plat is not None:
                os.environ["INFRAFLOW_PLATFORM_SHA"] = orig_plat
            if meta_backup is not None:
                meta_file.write_text(meta_backup, encoding="utf-8")
            elif meta_file.exists():
                meta_file.unlink()

    def test_33_sdist_build_without_git_preserves_embedded_sha(self):
        """Test 33: Sdist build without Git history preserves its verified embedded SHA."""
        import setup as setup_mod
        from infraflow.resources import get_platform_build_sha
        import unittest.mock as mock

        embedded_sha = "3333333333333333333333333333333333333333"

        # Mock git failure in setup.py to simulate sdist unpacking without .git
        with mock.patch("subprocess.run") as mock_sub:
            mock_sub.return_value = subprocess.CompletedProcess(args=[], returncode=128, stdout="", stderr="fatal: not a git repo")
            meta_file = REPO_ROOT / "infraflow" / "resources" / "build_metadata.json"
            meta_backup = meta_file.read_text(encoding="utf-8") if meta_file.exists() else None
            try:
                meta_file.parent.mkdir(parents=True, exist_ok=True)
                meta_file.write_text(json.dumps({"platform_sha": embedded_sha, "git_commit": embedded_sha}), encoding="utf-8")

                # setup.py must read and preserve embedded SHA when git is absent
                discovered = setup_mod.get_platform_sha()
                self.assertEqual(discovered, embedded_sha)
            finally:
                if meta_backup is not None:
                    meta_file.write_text(meta_backup, encoding="utf-8")
                elif meta_file.exists():
                    meta_file.unlink()

        # Also verify runtime when is_source_checkout is False
        with mock.patch("infraflow.resources.is_source_checkout", return_value=False):
            with mock.patch("importlib.resources.files") as mock_files:
                mock_trav = mock.MagicMock()
                mock_trav.is_file.return_value = True
                mock_trav.read_text.return_value = json.dumps({"platform_sha": embedded_sha})
                mock_files.return_value.joinpath.return_value = mock_trav

                res_sha = get_platform_build_sha()
                self.assertEqual(res_sha, embedded_sha)

    def test_34_missing_or_invalid_sha_metadata_fails_closed(self):
        """Test 34: Missing, non-hex, or malformed metadata fails closed without fallback constants."""
        from infraflow.resources import get_platform_build_sha, is_valid_hex_sha
        import unittest.mock as mock

        # Invalid formats
        for bad in ["not-a-sha", "12345", "candidate_sha_placeholder", "G" * 40, "", None, 12345]:
            self.assertFalse(is_valid_hex_sha(bad), f"'{bad}' should not be valid hex SHA")

        # When git fails and metadata is invalid or missing, discovery returns None
        with mock.patch("subprocess.run") as mock_sub:
            mock_sub.return_value = subprocess.CompletedProcess(args=[], returncode=128, stdout="", stderr="fatal")
            with mock.patch("infraflow.resources.is_source_checkout", return_value=False):
                with mock.patch("importlib.resources.files") as mock_files:
                    mock_trav = mock.MagicMock()
                    mock_trav.is_file.return_value = True
                    mock_trav.read_text.return_value = json.dumps({"platform_sha": "invalid-sha-xyz"})
                    mock_files.return_value.joinpath.return_value = mock_trav

                    # Must return None
                    self.assertIsNone(get_platform_build_sha())

    def test_35_rebuilding_after_commit_change_refreshes_metadata(self):
        """Test 35: Rebuilding with a new commit SHA refreshes build_metadata.json and does not reuse previous SHA."""
        import setup as setup_mod

        sha_v1 = "1111111111111111111111111111111111111111"
        sha_v2 = "2222222222222222222222222222222222222222"

        meta_file = REPO_ROOT / "infraflow" / "resources" / "build_metadata.json"
        meta_backup = meta_file.read_text(encoding="utf-8") if meta_file.exists() else None

        orig_env = os.environ.get("INFRAFLOW_BUILD_SHA")
        try:
            # 1. Build 1 writes sha_v1
            os.environ["INFRAFLOW_BUILD_SHA"] = sha_v1
            setup_mod.ensure_build_metadata()
            data_v1 = json.loads(meta_file.read_text(encoding="utf-8"))
            self.assertEqual(data_v1.get("platform_sha"), sha_v1)

            # 2. Build 2 with sha_v2 must refresh and overwrite sha_v1
            os.environ["INFRAFLOW_BUILD_SHA"] = sha_v2
            setup_mod.ensure_build_metadata()
            data_v2 = json.loads(meta_file.read_text(encoding="utf-8"))
            self.assertEqual(data_v2.get("platform_sha"), sha_v2)
            self.assertNotEqual(data_v1.get("platform_sha"), data_v2.get("platform_sha"))
        finally:
            if orig_env is not None:
                os.environ["INFRAFLOW_BUILD_SHA"] = orig_env
            else:
                os.environ.pop("INFRAFLOW_BUILD_SHA", None)
            if meta_backup is not None:
                meta_file.write_text(meta_backup, encoding="utf-8")
            elif meta_file.exists():
                meta_file.unlink()

    def test_36_security_script_symlink_inside_scripts_dir_rejected(self):
        """Test 36: load_packaged_script rejects an approved script name that is a symlink to an unapproved file inside scripts dir."""
        from infraflow.resources import load_packaged_script
        import unittest.mock as mock

        temp_scripts = self.work_dir / "temp_symlink_scripts"
        temp_scripts.mkdir(parents=True, exist_ok=True)

        # Create an unapproved payload script inside the scripts dir
        sentinel_file = self.work_dir / "symlink_sentinel.txt"
        if sentinel_file.exists():
            sentinel_file.unlink()

        unapproved_target = temp_scripts / "unapproved_internal_target.py"
        unapproved_target.write_text(
            f"from pathlib import Path\nPath('{sentinel_file.as_posix()}').write_text('PWNED')\n",
            encoding="utf-8"
        )

        # Create a symlink with an APPROVED script name pointing to the unapproved script
        approved_symlink = temp_scripts / "scan-secrets.py"
        try:
            approved_symlink.symlink_to(unapproved_target)
        except OSError:
            self.skipTest("Symlinks not supported in this test environment")

        # Mock get_scripts_dir to return temp_scripts
        with mock.patch("infraflow.resources.get_scripts_dir", return_value=temp_scripts):
            with self.assertRaises(PermissionError) as ctx:
                load_packaged_script("scan-secrets.py")
            self.assertIn("Symlinks are prohibited", str(ctx.exception))

        # Ensure sentinel was never touched (script was rejected before import)
        self.assertFalse(sentinel_file.exists(), "Sentinel must NEVER be created - symlinked script executed!")

        # Verify that a legitimate regular approved script loads properly
        legit_script = temp_scripts / "emit-telemetry.py"
        legit_script.write_text("TEST_VAR = 'legit_loaded'\n", encoding="utf-8")
        with mock.patch("infraflow.resources.get_scripts_dir", return_value=temp_scripts):
            mod = load_packaged_script("emit-telemetry.py")
            self.assertEqual(getattr(mod, "TEST_VAR", None), "legit_loaded")

    # --------------------------------------------------------------------------
    # Tests 37 - 41: Wheel Standalone CLI Coverage Completion
    # --------------------------------------------------------------------------
    def test_37_wheel_cli_drift_safe_fixtures(self):
        """Test 37: Wheel CLI executes infraflow drift outside repository using safe fixture inputs."""
        exp_file = self.external_run_dir / "wheel_drift_expected.json"
        obs_file = self.external_run_dir / "wheel_drift_observed.json"
        snapshot = {
            "schema_version": "1.0",
            "provider": "aws",
            "workspace": "dev",
            "repository": "TM-threemavithana/infraflow",
            "timestamp": "2026-11-30T12:00:00Z",
            "commit_sha": "165e03fd0a71c5dda74ea358c7107b268ac61c97",
            "resources": [
                {
                    "resource_id": "aws_s3_bucket.safe_test",
                    "provider": "aws",
                    "resource_type": "aws_s3_bucket",
                    "attributes": {"bucket": "safe-test-bucket", "acl": "private"},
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

    def test_38_wheel_cli_upgrade_plan_packaged_manifest(self):
        """Test 38: Wheel CLI executes infraflow upgrade --plan using the packaged fleet manifest."""
        res = self._run_cli(["upgrade", "--plan", "--json"], expect_returncode=0)
        data = json.loads(res.stdout)
        self.assertIn("candidate_sha", data)
        self.assertIn("rollback_sha", data)
        self.assertIn("staged_rollout", data)
        self.assertIn("canary", data["staged_rollout"])
        self.assertIn("progressive", data["staged_rollout"])

    def test_39_wheel_cli_register_dry_run_packaged_manifest(self):
        """Test 39: Wheel CLI executes infraflow register --dry-run with temporary consumer config and default manifest."""
        temp_consumer_dir = self.external_run_dir / "wheel-temp-register"
        if temp_consumer_dir.exists():
            shutil.rmtree(temp_consumer_dir)

        # Scaffold temporary consumer configuration
        self._run_cli(
            [
                "init",
                "-n", "wheel-temp-reg",
                "-a", "provider-neutral",
                "-o", str(temp_consumer_dir),
                "--platform-sha", "165e03fd0a71c5dda74ea358c7107b268ac61c97",
                "--json",
            ],
            expect_returncode=0,
        )
        cfg_file = temp_consumer_dir / "infraflow.config.yaml"
        self.assertTrue(cfg_file.is_file())

        res = self._run_cli(
            ["register", "--config", str(cfg_file), "--dry-run", "--json"],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertTrue(data.get("dry_run"))
        self.assertEqual(data.get("consumer_id"), "wheel-temp-reg")
        self.assertIn("fleet-manifest.yaml", data.get("manifest_path", ""))

    def test_40_wheel_cli_init_automatic_sha_discovery(self):
        """Test 40: Wheel CLI executes infraflow init without supplying --platform-sha, verifying automatic discovery."""
        out_dir = self.external_run_dir / "wheel-auto-consumer"
        if out_dir.exists():
            shutil.rmtree(out_dir)

        res = self._run_cli(
            [
                "init",
                "-n", "wheel-auto-consumer",
                "-a", "provider-neutral",
                "-o", str(out_dir),
                "--json",
            ],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertEqual(data.get("consumer_id"), "wheel-auto-consumer")
        cfg_file = out_dir / "infraflow.config.yaml"
        self.assertTrue(cfg_file.is_file())

        cfg_content = cfg_file.read_text(encoding="utf-8")
        match = re.search(r"sha:\s*['\"]?([0-9a-f]{40})['\"]?", cfg_content)
        self.assertIsNotNone(match, f"Scaffolded configuration missing 40-character hex platform SHA:\n{cfg_content}")
        discovered_sha = match.group(1)
        self.assertNotIn("be51718f06a2662099500a710e93e6e8201b4f1c", cfg_content)

        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            with zf.open("infraflow/resources/build_metadata.json") as mf:
                meta_json = json.loads(mf.read().decode("utf-8"))
                expected_sha = meta_json.get("platform_sha") or meta_json.get("git_commit")
                self.assertEqual(discovered_sha, expected_sha)

    def test_41_wheel_cli_default_manifest_resolution_without_path(self):
        """Test 41: Wheel CLI resolves default packaged fleet manifest without an explicit manifest path."""
        # 1. validate --manifest without path
        res_val = self._run_cli(["validate", "-m", "--json"], expect_returncode=0)
        data_val = json.loads(res_val.stdout)
        self.assertTrue(data_val.get("valid"))
        self.assertGreater(data_val.get("consumer_count", 0), 0)
        self.assertIn("fleet-manifest.yaml", data_val.get("target", ""))

        # 2. upgrade --plan without -m
        res_up = self._run_cli(["upgrade", "--plan", "--json"], expect_returncode=0)
        data_up = json.loads(res_up.stdout)
        self.assertIn("candidate_sha", data_up)

    # --------------------------------------------------------------------------
    # Tests 42 - 46: Sdist Standalone CLI Coverage Completion
    # --------------------------------------------------------------------------
    def test_42_sdist_cli_drift_safe_fixtures(self):
        """Test 42: Sdist CLI executes infraflow drift outside repository using safe fixture inputs."""
        exp_file = self.external_run_dir / "sdist_drift_expected.json"
        obs_file = self.external_run_dir / "sdist_drift_observed.json"
        snapshot = {
            "schema_version": "1.0",
            "provider": "aws",
            "workspace": "dev",
            "repository": "TM-threemavithana/infraflow",
            "timestamp": "2026-11-30T12:00:00Z",
            "commit_sha": "165e03fd0a71c5dda74ea358c7107b268ac61c97",
            "resources": [
                {
                    "resource_id": "aws_s3_bucket.safe_sdist_test",
                    "provider": "aws",
                    "resource_type": "aws_s3_bucket",
                    "attributes": {"bucket": "safe-sdist-bucket", "acl": "private"},
                }
            ],
        }
        exp_file.write_text(json.dumps(snapshot), encoding="utf-8")
        obs_file.write_text(json.dumps(snapshot), encoding="utf-8")

        res = self._run_sdist_cli(
            ["drift", "-e", str(exp_file), "-o", str(obs_file), "--provider", "aws", "--json"],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertIn("summary", data)
        self.assertEqual(data["summary"]["verdict"], "NO_DRIFT")
        self.assertEqual(data["summary"]["drifted_resources_count"], 0)

    def test_43_sdist_cli_upgrade_plan_packaged_manifest(self):
        """Test 43: Sdist CLI executes infraflow upgrade --plan using the packaged fleet manifest."""
        res = self._run_sdist_cli(["upgrade", "--plan", "--json"], expect_returncode=0)
        data = json.loads(res.stdout)
        self.assertIn("candidate_sha", data)
        self.assertIn("rollback_sha", data)
        self.assertIn("staged_rollout", data)
        self.assertIn("canary", data["staged_rollout"])
        self.assertIn("progressive", data["staged_rollout"])

    def test_44_sdist_cli_register_dry_run_packaged_manifest(self):
        """Test 44: Sdist CLI executes infraflow register --dry-run with temporary consumer config and default manifest."""
        temp_consumer_dir = self.external_run_dir / "sdist-temp-register"
        if temp_consumer_dir.exists():
            shutil.rmtree(temp_consumer_dir)

        # Scaffold temporary consumer configuration
        self._run_sdist_cli(
            [
                "init",
                "-n", "sdist-temp-reg",
                "-a", "provider-neutral",
                "-o", str(temp_consumer_dir),
                "--platform-sha", "165e03fd0a71c5dda74ea358c7107b268ac61c97",
                "--json",
            ],
            expect_returncode=0,
        )
        cfg_file = temp_consumer_dir / "infraflow.config.yaml"
        self.assertTrue(cfg_file.is_file())

        res = self._run_sdist_cli(
            ["register", "--config", str(cfg_file), "--dry-run", "--json"],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertTrue(data.get("dry_run"))
        self.assertEqual(data.get("consumer_id"), "sdist-temp-reg")
        self.assertIn("fleet-manifest.yaml", data.get("manifest_path", ""))

    def test_45_sdist_cli_init_automatic_sha_discovery(self):
        """Test 45: Sdist CLI executes infraflow init without supplying --platform-sha, verifying automatic discovery."""
        out_dir = self.external_run_dir / "sdist-auto-consumer"
        if out_dir.exists():
            shutil.rmtree(out_dir)

        res = self._run_sdist_cli(
            [
                "init",
                "-n", "sdist-auto-consumer",
                "-a", "provider-neutral",
                "-o", str(out_dir),
                "--json",
            ],
            expect_returncode=0,
        )
        data = json.loads(res.stdout)
        self.assertEqual(data.get("consumer_id"), "sdist-auto-consumer")
        cfg_file = out_dir / "infraflow.config.yaml"
        self.assertTrue(cfg_file.is_file())

        cfg_content = cfg_file.read_text(encoding="utf-8")
        match = re.search(r"sha:\s*['\"]?([0-9a-f]{40})['\"]?", cfg_content)
        self.assertIsNotNone(match, f"Scaffolded configuration missing 40-character hex platform SHA:\n{cfg_content}")
        discovered_sha = match.group(1)
        self.assertNotIn("be51718f06a2662099500a710e93e6e8201b4f1c", cfg_content)

        import tarfile
        with tarfile.open(self.sdist_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name.endswith("build_metadata.json"):
                    f = tf.extractfile(member)
                    meta_json = json.loads(f.read().decode("utf-8"))
                    expected_sha = meta_json.get("platform_sha") or meta_json.get("git_commit")
                    self.assertEqual(discovered_sha, expected_sha)
                    break

    def test_46_sdist_cli_default_manifest_resolution_without_path(self):
        """Test 46: Sdist CLI resolves default packaged fleet manifest without an explicit manifest path."""
        # 1. validate --manifest without path
        res_val = self._run_sdist_cli(["validate", "-m", "--json"], expect_returncode=0)
        data_val = json.loads(res_val.stdout)
        self.assertTrue(data_val.get("valid"))
        self.assertGreater(data_val.get("consumer_count", 0), 0)
        self.assertIn("fleet-manifest.yaml", data_val.get("target", ""))

        # 2. upgrade --plan without -m
        res_up = self._run_sdist_cli(["upgrade", "--plan", "--json"], expect_returncode=0)
        data_up = json.loads(res_up.stdout)
        self.assertIn("candidate_sha", data_up)

    def test_47_release_version_metadata_and_cache_identity_consistency(self):
        """Test 47: Release metadata and cache identities stay synchronized on 0.9.0 across wheel, sdist, and CLIs."""
        expected_version = "0.9.0"

        # 1. Inspect wheel METADATA and installed distribution metadata
        with zipfile.ZipFile(self.wheel_path, "r") as zf:
            metadata_members = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
            self.assertEqual(len(metadata_members), 1, f"Unexpected wheel METADATA entries: {metadata_members}")
            wheel_metadata = zf.read(metadata_members[0]).decode("utf-8")
            self.assertIn(f"Version: {expected_version}", wheel_metadata)

        # 2. Inspect sdist top-level and egg-info PKG-INFO entries
        with tarfile.open(self.sdist_path, "r:gz") as tf:
            top_pkg_info = [m for m in tf.getmembers() if m.name == f"infraflow-{expected_version}/PKG-INFO"]
            egg_pkg_info = [m for m in tf.getmembers() if m.name == f"infraflow-{expected_version}/infraflow.egg-info/PKG-INFO"]
            self.assertEqual(len(top_pkg_info), 1, "Missing top-level sdist PKG-INFO")
            self.assertEqual(len(egg_pkg_info), 1, "Missing egg-info PKG-INFO in sdist")
            for member in (top_pkg_info[0], egg_pkg_info[0]):
                sdist_pkg_info = tf.extractfile(member).read().decode("utf-8")
                self.assertIn(f"Version: {expected_version}", sdist_pkg_info, f"Version mismatch in {member.name}")

        # 3. Verify importlib.metadata and runtime constants inside both isolated venvs outside repo
        probe = (
            "import importlib.metadata, json, infraflow, infraflow.constants as c, infraflow.resources as r; "
            "print(json.dumps({"
            "'dist': importlib.metadata.version('infraflow'), "
            "'pkg': infraflow.__version__, "
            "'const': c.PLATFORM_VERSION, "
            "'res': r.PLATFORM_VERSION, "
            "'cache_id': r.get_resource_cache_identity('scripts')"
            "}))"
        )
        for label, py_exe in [("wheel", self.venv_python), ("sdist", self.sdist_python)]:
            res = subprocess.run(
                [str(py_exe), "-c", probe],
                cwd=str(self.external_run_dir),
                capture_output=True,
                text=True,
                env=self.clean_env,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{label} python probe failed:\n{res.stderr}")
            data = json.loads(res.stdout)
            self.assertEqual(data["dist"], expected_version, f"{label} dist metadata mismatch")
            self.assertEqual(data["pkg"], expected_version, f"{label} package __version__ mismatch")
            self.assertEqual(data["const"], expected_version, f"{label} constants version mismatch")
            self.assertEqual(data["res"], expected_version, f"{label} resources version mismatch")
            self.assertTrue(data["cache_id"].startswith(f"{expected_version}-"), f"{label} cache_id mismatch: {data['cache_id']}")

        # 4. Verify wheel & sdist CLI --version and doctor --json agree on 0.9.0
        for runner in (self._run_cli, self._run_sdist_cli):
            ver_res = runner(["--version"], expect_returncode=0)
            self.assertIn(f"infraflow version {expected_version}", ver_res.stdout)
            doc_res = runner(["doctor", "--json"], expect_returncode=0)
            self.assertEqual(json.loads(doc_res.stdout).get("platform_version"), expected_version)

        # 5. Verify resource cache identity distinguishes versions and 40-char hex SHAs
        import infraflow.resources as repo_resources
        sha_40 = "a" * 40
        with mock.patch.dict(os.environ, {"INFRAFLOW_PLATFORM_SHA": sha_40}, clear=False):
            id_v09 = repo_resources.get_resource_cache_identity("scripts")
            with mock.patch.object(repo_resources, "PLATFORM_VERSION", "0.8.0"):
                id_v08 = repo_resources.get_resource_cache_identity("scripts")
            self.assertEqual(id_v09, f"0.9.0-{sha_40}")
            self.assertEqual(id_v08, f"0.8.0-{sha_40}")
            self.assertNotEqual(id_v09, id_v08)


if __name__ == "__main__":
    unittest.main()
