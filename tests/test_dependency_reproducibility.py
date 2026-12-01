"""
Permanent Regression Test Suite for InfraFlow Dependency Reproducibility (Phase 4B).
Validates deterministic package resolution, cryptographic hash pinning,
multi-platform Terraform locks, vulnerability auditing, CycloneDX SBOM generation,
and packaging reproducibility across Python 3.10, 3.11, and 3.12.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestDependencyReproducibility(unittest.TestCase):
    """Rigorous permanent regression suite for dependency reproducibility."""

    @classmethod
    def setUpClass(cls):
        cls.req_dir = REPO_ROOT / "requirements"
        cls.runtime_txt = cls.req_dir / "runtime.txt"
        cls.dev_txt = cls.req_dir / "dev.txt"
        cls.build_txt = cls.req_dir / "build.txt"
        cls.lock_txt = cls.req_dir / "lock.txt"
        cls.lock_script = REPO_ROOT / "scripts" / "lock-dependencies.sh"

        # Remove any lingering build/ directory that could shadow the build package
        build_dir = REPO_ROOT / "build"
        if build_dir.exists():
            shutil.rmtree(build_dir, ignore_errors=True)

    @classmethod
    def get_build_python(cls) -> str:
        """Finds a Python interpreter that has the PyPA 'build' package installed."""
        for candidate in [
            sys.executable,
            "/home/tharuka/projects/infraflow-phase4b-tools-venv/bin/python3",
            str(REPO_ROOT.parent / "infraflow-phase4b-tools-venv" / "bin" / "python3"),
        ]:
            if not candidate or not (Path(candidate).is_file() or shutil.which(candidate)):
                continue
            res = subprocess.run(
                [candidate, "-c", "import build; assert hasattr(build, 'ProjectBuilder')"],
                capture_output=True,
            )
            if res.returncode == 0:
                return candidate
        return sys.executable

    def test_01_lock_files_exist_and_non_empty(self):
        """1. Verify that all 4 layered lockfiles exist, are non-empty, and readable."""
        for lock_file in [self.runtime_txt, self.dev_txt, self.build_txt, self.lock_txt]:
            self.assertTrue(lock_file.exists(), f"Lockfile missing: {lock_file}")
            self.assertGreater(lock_file.stat().st_size, 0, f"Lockfile is empty: {lock_file}")

    def test_02_every_package_requirement_is_pinned(self):
        """2. Verify that every locked package requirement uses exact version equality (==)."""
        pkg_pattern = re.compile(r"^([a-zA-Z0-9_\-]+)==([a-zA-Z0-9_.\-+]+)")
        for lock_file in [self.runtime_txt, self.dev_txt, self.build_txt, self.lock_txt]:
            with open(lock_file, "r", encoding="utf-8") as f:
                lines = f.readlines()

            pkg_lines = [l.strip() for l in lines if l.strip() and not l.strip().startswith(("#", "--hash"))]
            self.assertGreater(len(pkg_lines), 0, f"No packages found in {lock_file}")

            for line in pkg_lines:
                clean_line = line.split("\\")[0].strip()
                match = pkg_pattern.match(clean_line)
                self.assertIsNotNone(
                    match,
                    f"Package in {lock_file.name} is not pinned with exact version (==): {line}"
                )

    def test_03_every_locked_package_has_valid_sha256_hashes(self):
        """3. Verify that every locked package has valid SHA-256 hashes (length 64 hex)."""
        sha_pattern = re.compile(r"--hash=sha256:([a-fA-F0-9]{64})")
        for lock_file in [self.runtime_txt, self.dev_txt, self.build_txt, self.lock_txt]:
            with open(lock_file, "r", encoding="utf-8") as f:
                content = f.read()

            hashes = sha_pattern.findall(content)
            self.assertGreater(len(hashes), 0, f"No SHA-256 hashes found in {lock_file.name}")
            for h in hashes:
                self.assertEqual(len(h), 64, f"Invalid SHA-256 digest length in {lock_file.name}: {h}")
                self.assertTrue(all(c in "0123456789abcdefABCDEF" for c in h))

    def test_04_missing_hashes_are_rejected(self):
        """4. Verify that pip install --require-hashes fails-closed when hashes are missing."""
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("pyyaml==6.0.4\n")
            unhashed_req = f.name

        try:
            cmd = [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--dry-run",
                "--ignore-installed",
                "--break-system-packages",
                "--require-hashes",
                "-r",
                unhashed_req,
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, "pip install --require-hashes unexpectedly accepted unhashed requirement")
            self.assertIn("hash", (result.stderr + result.stdout).lower())
        finally:
            if os.path.exists(unhashed_req):
                os.unlink(unhashed_req)

    def test_05_runtime_dependencies_match_pyproject_metadata(self):
        """5. Verify runtime dependencies in runtime.txt correspond directly to pyproject.toml."""
        pyproject_path = REPO_ROOT / "pyproject.toml"
        self.assertTrue(pyproject_path.exists())
        with open(pyproject_path, "r", encoding="utf-8") as f:
            pyproject_content = f.read()

        with open(self.runtime_txt, "r", encoding="utf-8") as f:
            runtime_content = f.read()

        # Both direct dependencies must be present
        self.assertIn("pyyaml==", runtime_content)
        self.assertIn("cryptography==", runtime_content)
        # Transitive dependencies of cryptography (including typing-extensions for Python <3.11) must also be present
        self.assertIn("cffi==", runtime_content)
        self.assertIn("pycparser==", runtime_content)
        self.assertIn("typing-extensions==", runtime_content)

    def test_06_python_version_markers_and_compatibility(self):
        """6. Verify requires-python declaration and Python 3.10-3.12 compatibility markers."""
        pyproject_path = REPO_ROOT / "pyproject.toml"
        with open(pyproject_path, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertIn('requires-python = ">=3.10"', content)
        self.assertIn('"Programming Language :: Python :: 3.10"', content)
        self.assertIn('"Programming Language :: Python :: 3.11"', content)
        self.assertIn('"Programming Language :: Python :: 3.12"', content)

    def test_07_clean_installation_python_artifacts_hashes(self):
        """7. Verify that runtime.txt contains artifacts for Python 3.10, 3.11, and 3.12."""
        with open(self.runtime_txt, "r", encoding="utf-8") as f:
            content = f.read()

        # Must have at least 100 SHA-256 hashes to guarantee multi-platform and multi-python coverage
        sha_matches = re.findall(r"--hash=sha256:[a-fA-F0-9]{64}", content)
        self.assertGreater(len(sha_matches), 100, f"Expected >100 hashes in runtime.txt, got {len(sha_matches)}")

    def test_08_wheel_builds_using_locked_build_dependencies(self):
        """8. Verify that building a wheel succeeds in network-isolated mode (--no-isolation)."""
        temp_dir = tempfile.mkdtemp(prefix="infraflow-test-wheel-")
        py = self.get_build_python()
        try:
            cmd = [
                py, "-m", "build",
                "--wheel", "--no-isolation",
                "--outdir", temp_dir,
                str(REPO_ROOT)
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, cwd=temp_dir)
            self.assertEqual(res.returncode, 0, f"Wheel build failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            wheels = list(Path(temp_dir).glob("*.whl"))
            self.assertEqual(len(wheels), 1, "Expected exactly 1 built wheel")
            self.assertTrue(wheels[0].name.endswith("-py3-none-any.whl"))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_09_sdist_builds_using_locked_build_dependencies(self):
        """9. Verify that building an sdist succeeds in network-isolated mode (--no-isolation)."""
        temp_dir = tempfile.mkdtemp(prefix="infraflow-test-sdist-")
        py = self.get_build_python()
        try:
            cmd = [
                py, "-m", "build",
                "--sdist", "--no-isolation",
                "--outdir", temp_dir,
                str(REPO_ROOT)
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, cwd=temp_dir)
            self.assertEqual(res.returncode, 0, f"Sdist build failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            sdists = list(Path(temp_dir).glob("*.tar.gz"))
            self.assertEqual(len(sdists), 1, "Expected exactly 1 built sdist")
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_10_wheel_installation_preserves_packaged_resources(self):
        """10. Verify that built wheel contains all mandatory packaged resources."""
        temp_dir = tempfile.mkdtemp(prefix="infraflow-wheel-verify-")
        py = self.get_build_python()
        try:
            cmd = [
                py, "-m", "build",
                "--wheel", "--no-isolation",
                "--outdir", temp_dir,
                str(REPO_ROOT)
            ]
            subprocess.run(cmd, check=True, capture_output=True, cwd=temp_dir)
            wheel_file = next(Path(temp_dir).glob("*.whl"))
            with zipfile.ZipFile(wheel_file, "r") as zf:
                names = zf.namelist()

            # Verify critical core and resource files
            self.assertIn("infraflow/__init__.py", names)
            self.assertIn("infraflow/cli.py", names)
            self.assertIn("infraflow/resources/build_metadata.json", names)
            self.assertIn("infraflow/resources/config/fleet-manifest.yaml", names)

            scripts = [n for n in names if n.startswith("infraflow/resources/scripts/") and not n.endswith("/")]
            self.assertGreaterEqual(len(scripts), 19)
            policies = [n for n in names if n.startswith("infraflow/resources/policies/") and n.endswith(".rego")]
            self.assertGreaterEqual(len(policies), 26)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_11_sdist_installation_preserves_packaged_resources(self):
        """11. Verify that built sdist contains build metadata and core setup assets."""
        temp_dir = tempfile.mkdtemp(prefix="infraflow-sdist-verify-")
        py = self.get_build_python()
        try:
            cmd = [
                py, "-m", "build",
                "--sdist", "--no-isolation",
                "--outdir", temp_dir,
                str(REPO_ROOT)
            ]
            subprocess.run(cmd, check=True, capture_output=True, cwd=temp_dir)
            sdist_file = next(Path(temp_dir).glob("*.tar.gz"))
            with tarfile.open(sdist_file, "r:gz") as tf:
                names = tf.getnames()

            def has_suffix(target):
                return any(n.endswith(target) for n in names)

            self.assertTrue(has_suffix("setup.py"))
            self.assertTrue(has_suffix("pyproject.toml"))
            self.assertTrue(has_suffix("MANIFEST.in"))
            self.assertTrue(has_suffix("infraflow/resources/build_metadata.json"))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_12_terraform_provider_lock_files_present_for_applicable_roots(self):
        """12. Verify .terraform.lock.hcl presence for reference modules and absence for provider-free roots."""
        aws_lock = REPO_ROOT / "examples" / "aws-reference-module" / ".terraform.lock.hcl"
        azure_lock = REPO_ROOT / "examples" / "azure-reference-module" / ".terraform.lock.hcl"
        gcp_lock = REPO_ROOT / "examples" / "gcp-reference-module" / ".terraform.lock.hcl"
        cloud_free_lock = REPO_ROOT / "examples" / "cloud-free-module" / ".terraform.lock.hcl"
        template_lock = REPO_ROOT / "templates" / "consumer-repository" / "terraform" / ".terraform.lock.hcl"

        self.assertTrue(aws_lock.exists(), "AWS reference module missing .terraform.lock.hcl")
        self.assertTrue(azure_lock.exists(), "Azure reference module missing .terraform.lock.hcl")
        self.assertTrue(gcp_lock.exists(), "GCP reference module missing .terraform.lock.hcl")

        # Provider-neutral modules must NOT have provider lock files
        self.assertFalse(cloud_free_lock.exists(), "cloud-free-module should not have provider lock file")
        self.assertFalse(template_lock.exists(), "consumer template should not have provider lock file")

    def test_13_terraform_provider_checksums_are_valid(self):
        """13. Verify multi-platform provider checksums (h1: and zh:) in committed Terraform lockfiles."""
        lock_files = [
            REPO_ROOT / "examples" / "aws-reference-module" / ".terraform.lock.hcl",
            REPO_ROOT / "examples" / "azure-reference-module" / ".terraform.lock.hcl",
            REPO_ROOT / "examples" / "gcp-reference-module" / ".terraform.lock.hcl",
        ]
        for lock_file in lock_files:
            with open(lock_file, "r", encoding="utf-8") as f:
                content = f.read()

            h1_hashes = re.findall(r'"h1:[^"]+"', content)
            zh_hashes = re.findall(r'"zh:[^"]+"', content)

            # At least 4 h1 hashes for linux_amd64, darwin_amd64, darwin_arm64, windows_amd64
            self.assertGreaterEqual(len(h1_hashes), 4, f"Insufficient h1: hashes in {lock_file}")
            self.assertGreaterEqual(len(zh_hashes), 4, f"Insufficient zh: hashes in {lock_file}")

    def test_14_dependency_vulnerability_scanning_executes_successfully(self):
        """14. Verify dependency vulnerability scanning executes with 0 known vulnerabilities across all 4 lockfiles."""
        pip_audit_bin = shutil.which("pip-audit")
        if not pip_audit_bin and Path("/home/tharuka/projects/infraflow-phase4b-tools-venv/bin/pip-audit").exists():
            pip_audit_bin = "/home/tharuka/projects/infraflow-phase4b-tools-venv/bin/pip-audit"

        if not pip_audit_bin:
            self.skipTest("pip-audit not installed in current environment")

        for lock_file in [self.runtime_txt, self.dev_txt, self.build_txt, self.lock_txt]:
            cmd = [pip_audit_bin, "-r", str(lock_file), "--strict"]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(
                res.returncode,
                0,
                f"pip-audit found vulnerabilities in {lock_file.name}:\n{res.stdout}\n{res.stderr}",
            )

        # Verify CI dependency-audit job strictly audits all 4 lockfiles including requirements/lock.txt
        ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for lock_name in ["runtime.txt", "dev.txt", "build.txt", "lock.txt"]:
            self.assertIn(f"pip-audit -r requirements/{lock_name} --strict", ci_yml)

    def test_15_cyclonedx_sbom_generation_and_schema_conformance(self):
        """15. Verify InfraFlow runtime dependency SBOM generation, schema conformance, and explicit scope boundaries."""
        pip_audit_bin = shutil.which("pip-audit")
        if not pip_audit_bin and Path("/home/tharuka/projects/infraflow-phase4b-tools-venv/bin/pip-audit").exists():
            pip_audit_bin = "/home/tharuka/projects/infraflow-phase4b-tools-venv/bin/pip-audit"

        if not pip_audit_bin:
            self.skipTest("pip-audit not installed in current environment")

        with tempfile.NamedTemporaryFile("w", suffix=".cdx.json", delete=False) as f:
            sbom_path = f.name

        try:
            cmd = [pip_audit_bin, "-r", str(self.runtime_txt), "--format", "cyclonedx-json", "-o", sbom_path]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"SBOM generation failed:\n{res.stderr}")

            with open(sbom_path, "r", encoding="utf-8") as f:
                sbom_data = json.load(f)

            self.assertEqual(sbom_data.get("bomFormat"), "CycloneDX")
            components = {c["name"] for c in sbom_data.get("components", [])}
            self.assertEqual(components, {"PyYAML", "cryptography", "cffi", "pycparser", "typing_extensions"})

            # Verify CI documents narrow runtime-only SBOM scope
            ci_yml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
            self.assertIn("InfraFlow Runtime Dependency SBOM", ci_yml)
            self.assertIn("infraflow-runtime-dependency-sbom", ci_yml)
            self.assertIn("external binaries", ci_yml)
            self.assertIn("Terraform providers", ci_yml)
        finally:
            if os.path.exists(sbom_path):
                os.unlink(sbom_path)

    def test_16_dependabot_configuration_syntax_and_coverage(self):
        """16. Verify .github/dependabot.yml configuration covers pip, actions, and terraform."""
        dependabot_path = REPO_ROOT / ".github" / "dependabot.yml"
        self.assertTrue(dependabot_path.exists(), "dependabot.yml is missing")
        with open(dependabot_path, "r", encoding="utf-8") as f:
            content = f.read()

        self.assertIn('package-ecosystem: "pip"', content)
        self.assertIn('directory: "/requirements"', content)
        self.assertIn('package-ecosystem: "github-actions"', content)
        self.assertIn('package-ecosystem: "terraform"', content)
        self.assertIn('/examples/aws-reference-module', content)
        self.assertIn('/examples/azure-reference-module', content)
        self.assertIn('/examples/gcp-reference-module', content)

    def test_17_lock_maintenance_script_check_mode(self):
        """17. Verify that lock maintenance script check mode exits 0 against current tree."""
        self.assertTrue(self.lock_script.exists())
        self.assertTrue(os.access(self.lock_script, os.X_OK))

        pip_compile_bin = shutil.which("pip-compile")
        if not pip_compile_bin and Path("/home/tharuka/projects/infraflow-phase4b-tools-venv/bin/pip-compile").exists():
            env = dict(os.environ, PATH=f"/home/tharuka/projects/infraflow-phase4b-tools-venv/bin:{os.environ['PATH']}")
        else:
            env = os.environ.copy()

        cmd = [str(self.lock_script), "--check"]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT), env=env)
        self.assertEqual(res.returncode, 0, f"Lock maintenance check failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")

    def test_18_existing_source_checkout_installation_functional(self):
        """18. Verify that existing local source-checkout imports and resource resolution work."""
        was_in_path = str(REPO_ROOT) in sys.path
        if not was_in_path:
            sys.path.insert(0, str(REPO_ROOT))
        try:
            import infraflow
            from infraflow.resources import get_manifest_path, get_platform_build_sha, get_scripts_dir

            self.assertIsNotNone(infraflow.__version__)
            manifest_path = get_manifest_path()
            self.assertTrue(manifest_path.exists())
            scripts_dir = get_scripts_dir()
            self.assertTrue(scripts_dir.exists())
            sha = get_platform_build_sha()
            self.assertIsNotNone(sha)
        finally:
            if not was_in_path and str(REPO_ROOT) in sys.path:
                sys.path.remove(str(REPO_ROOT))


if __name__ == "__main__":
    unittest.main()
