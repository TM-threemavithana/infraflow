"""
Regression Suite for Packaged Resource Resolution, python -m infraflow Entrypoint,
Secret Scanner CLI, Terraform Plan Analyzer, and Fleet Governance Auditor.
"""

import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import infraflow.resources as ir

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_script(name: str, filename: str):
    path = REPO_ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


scan_secrets = load_script("scan_secrets_cov", "scan-secrets.py")
analyze_plan = load_script("analyze_plan_cov", "analyze-plan.py")
audit_fleet = load_script("audit_fleet_cov", "audit-consumer-fleet.py")


class TestPackagedResourcesAndMainEntrypoint(unittest.TestCase):
    """Covers infraflow/__main__.py and edge/security paths in infraflow/resources/__init__.py."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-res-test-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_module_entrypoint_version_and_unknown_command(self):
        ok = subprocess.run(
            [sys.executable, "-m", "infraflow", "--version"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok.returncode, 0)
        self.assertIn("infraflow version", ok.stdout)

        bad = subprocess.run(
            [sys.executable, "-m", "infraflow", "nonexistent-subcmd"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad.returncode, 0)

    def test_validate_resource_subpath_rejects_traversal_and_invalid_inputs(self):
        self.assertEqual(ir.validate_resource_subpath(""), [])
        self.assertEqual(ir.validate_resource_subpath("scripts/analyze-plan.py"), ["scripts", "analyze-plan.py"])
        for invalid in [
            123,
            "scripts\0bad",
            "/etc/passwd",
            "\\windows\\system32",
            "C:\\temp",
            "scripts/../policies",
            "scripts/./foo",
            "unapproved_root/foo",
        ]:
            with self.assertRaises(ValueError):
                ir.validate_resource_subpath(invalid)  # type: ignore[arg-type]

    def test_is_valid_hex_sha_and_build_sha_resolution(self):
        self.assertFalse(ir.is_valid_hex_sha(None))
        self.assertFalse(ir.is_valid_hex_sha("short"))
        self.assertFalse(ir.is_valid_hex_sha("z" * 40))
        self.assertTrue(ir.is_valid_hex_sha("  " + "a1b2c3d4" * 5 + " "))

        with mock.patch.dict(os.environ, {"INFRAFLOW_BUILD_SHA": "B" * 40}):
            self.assertEqual(ir.get_platform_build_sha(), "b" * 40)

        with mock.patch.dict(os.environ, {"INFRAFLOW_BUILD_SHA": "", "INFRAFLOW_PLATFORM_SHA": ""}), \
             mock.patch.object(ir, "is_source_checkout", return_value=False):
            meta_sha = ir.get_platform_build_sha()
            self.assertTrue(meta_sha is None or ir.is_valid_hex_sha(meta_sha))

    def test_cache_and_lock_dir_platform_branches(self):
        cache_override = self.tmp / "custom-cache"
        lock_override = self.tmp / "custom-locks"
        with mock.patch.dict(os.environ, {"INFRAFLOW_CACHE_DIR": str(cache_override), "INFRAFLOW_LOCK_DIR": str(lock_override)}):
            self.assertEqual(ir.get_user_cache_dir(), cache_override.resolve())
            self.assertEqual(ir.get_default_lock_dir(), lock_override.resolve())

        fake_home = self.tmp / "home"
        fake_home.mkdir()
        for sys_name in ["Windows", "Darwin", "Linux"]:
            with mock.patch.dict(
                os.environ,
                {
                    "INFRAFLOW_CACHE_DIR": "",
                    "INFRAFLOW_LOCK_DIR": "",
                    "LOCALAPPDATA": str(fake_home / "AppLocal"),
                    "XDG_CACHE_HOME": str(fake_home / "xdg_cache"),
                    "XDG_STATE_HOME": str(fake_home / "xdg_state"),
                },
            ), mock.patch.object(platform, "system", return_value=sys_name), \
               mock.patch.object(Path, "home", return_value=fake_home):
                self.assertTrue(ir.get_user_cache_dir().is_dir())
                self.assertTrue(ir.get_default_lock_dir().is_dir())

    def test_materialize_and_load_packaged_script_security_boundaries(self):
        fake_pkg_config = self.tmp / "pkg-src" / "config"
        fake_pkg_config.mkdir(parents=True)
        (fake_pkg_config / "fleet-manifest.yaml").write_text("schema_version: '1.0'\n", encoding="utf-8")
        fake_pkg_scripts = self.tmp / "pkg-src" / "scripts"
        fake_pkg_scripts.mkdir(parents=True)
        (fake_pkg_scripts / "run.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

        def fake_traversable(subpath: str):
            return (self.tmp / "pkg-src" / subpath)

        with mock.patch.dict(os.environ, {"INFRAFLOW_CACHE_DIR": str(self.tmp / "pkg-cache")}), \
             mock.patch.object(ir, "is_source_checkout", return_value=False), \
             mock.patch.object(ir, "get_resource_traversable", side_effect=fake_traversable):
            mat_config = ir.materialize_resource_directory("config")
            self.assertTrue((mat_config / "fleet-manifest.yaml").is_file())
            self.assertTrue((mat_config / ".infraflow_cache_marker.json").is_file())
            # Second call hits fast-path cache
            self.assertEqual(ir.materialize_resource_directory("config"), mat_config)
            # Corrupt marker forces clean re-materialization
            (mat_config / ".infraflow_cache_marker.json").write_text("{corrupt", encoding="utf-8")
            self.assertTrue((ir.materialize_resource_directory("config") / "fleet-manifest.yaml").is_file())

            mat_scripts = ir.materialize_resource_directory("scripts")
            self.assertTrue((mat_scripts / "run.sh").is_file())

            with self.assertRaises(ValueError):
                ir.materialize_resource_directory("build_metadata.json")

        # load_packaged_script rejections
        for bad_script in [123, "../escape.py", "a/b.py", "a\\b.py", "unapproved.py"]:
            with self.assertRaises(ValueError):
                ir.load_packaged_script(bad_script)  # type: ignore[arg-type]

        # Symlink script rejection inside controlled scripts dir
        fake_scripts = self.tmp / "fake-scripts"
        fake_scripts.mkdir()
        target_outside = self.tmp / "outside.py"
        target_outside.write_text("X = 1\n", encoding="utf-8")
        symlink_script = fake_scripts / "analyze-plan.py"
        symlink_script.symlink_to(target_outside)
        with mock.patch.dict(os.environ, {"INFRAFLOW_SCRIPTS_DIR": str(fake_scripts)}):
            with self.assertRaises(PermissionError):
                ir.load_packaged_script("analyze-plan.py")

        missing_scripts = self.tmp / "empty-scripts"
        missing_scripts.mkdir()
        with mock.patch.dict(os.environ, {"INFRAFLOW_SCRIPTS_DIR": str(missing_scripts)}):
            with self.assertRaises(FileNotFoundError):
                ir.load_packaged_script("analyze-plan.py")

        # Missing explicit manifest raises FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            ir.get_manifest_path(self.tmp / "nonexistent.yaml")


class TestScanSecretsCLI(unittest.TestCase):
    """Covers scripts/scan-secrets.py CLI, JSON output, gitleaks branches, and exit codes."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-scan-test-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_run_gitleaks_branches(self):
        with mock.patch.object(scan_secrets, "check_gitleaks_available", return_value=None):
            clean, findings, msg = scan_secrets.run_gitleaks(self.tmp)
            self.assertTrue(clean)
            self.assertEqual(findings, [])
            self.assertIn("not installed", msg)

        with mock.patch.object(scan_secrets, "check_gitleaks_available", return_value="/usr/bin/gitleaks"), \
             mock.patch.object(scan_secrets.subprocess, "run") as mock_run:
            mock_run.return_value = mock.Mock(returncode=0)
            self.assertEqual(scan_secrets.run_gitleaks(self.tmp)[0], True)

            mock_run.return_value = mock.Mock(returncode=2)
            clean2, findings2, _ = scan_secrets.run_gitleaks(self.tmp)
            self.assertFalse(clean2)
            self.assertEqual(findings2[0]["rule_id"], "GITLEAKS-DETECT")

            mock_run.return_value = mock.Mock(returncode=3)
            self.assertTrue(scan_secrets.run_gitleaks(self.tmp)[0])

            mock_run.side_effect = OSError("exec failure")
            self.assertTrue(scan_secrets.run_gitleaks(self.tmp)[0])

    def test_scan_secrets_cli_clean_dirty_and_missing(self):
        # Nonexistent target path exits 2
        self.assertEqual(scan_secrets.main(["-t", str(self.tmp / "absent")]), 2)

        # Clean workspace with JSON output file and stdout
        clean_dir = self.tmp / "clean"
        clean_dir.mkdir()
        (clean_dir / "main.tf").write_text('resource "null_resource" "ok" {}\n', encoding="utf-8")
        out_json = self.tmp / "out" / "scan.json"
        rc_clean = scan_secrets.main(["-t", str(clean_dir), "-o", str(out_json), "--json"])
        self.assertEqual(rc_clean, 0)
        self.assertTrue(out_json.is_file())
        self.assertTrue(json.loads(out_json.read_text(encoding="utf-8"))["is_clean"])

        # Dirty workspace with mock AWS access key triggers exit 1 and redacts secret in output
        dirty_dir = self.tmp / "dirty"
        dirty_dir.mkdir()
        fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
        (dirty_dir / "vars.tfvars").write_text(f'aws_access_key = "{fake_key}"\n', encoding="utf-8")
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "scan-secrets.py"), "-t", str(dirty_dir)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAIL", res.stdout)
        self.assertNotIn(fake_key, res.stdout)

        # Supplemental gitleaks finding promotion via mocked gitleaks
        with mock.patch.object(scan_secrets, "check_gitleaks_available", return_value="/usr/bin/gitleaks"), \
             mock.patch.object(scan_secrets, "run_gitleaks", return_value=(False, [{"rule_id": "GITLEAKS-DETECT", "file_path": "f", "line_number": 1, "severity": "HIGH", "description": "leak"}], "leaks")):
            rc_gl = scan_secrets.main(["-t", str(clean_dir), "--check-gitleaks", "-q"])
            self.assertEqual(rc_gl, 1)


class TestAnalyzePlanAndAuditFleet(unittest.TestCase):
    """Covers scripts/analyze-plan.py and scripts/audit-consumer-fleet.py."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-plan-audit-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_analyze_plan_classification_redaction_markdown_and_cli(self):
        self.assertEqual(analyze_plan.classify_actions([]), "no-op")
        self.assertEqual(analyze_plan.classify_actions(["no-op"]), "no-op")
        self.assertEqual(analyze_plan.classify_actions(["create"]), "create")
        self.assertEqual(analyze_plan.classify_actions(["update"]), "update")
        self.assertEqual(analyze_plan.classify_actions(["delete"]), "delete")
        self.assertEqual(analyze_plan.classify_actions(["delete", "create"]), "replace")
        self.assertEqual(analyze_plan.classify_actions(["read"]), "read")
        self.assertEqual(analyze_plan.classify_actions(["forget"]), "unknown")

        with self.assertRaises(FileNotFoundError):
            analyze_plan.analyze_plan(str(self.tmp / "missing.json"))

        bad_json = self.tmp / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            analyze_plan.analyze_plan(str(bad_json))

        errored_json = self.tmp / "errored.json"
        errored_json.write_text(json.dumps({"errored": True}), encoding="utf-8")
        with self.assertRaises(ValueError):
            analyze_plan.analyze_plan(str(errored_json))

        plan_file = self.tmp / "plan.json"
        plan_file.write_text(
            json.dumps({
                "format_version": "1.2",
                "terraform_version": "1.6.6",
                "resource_changes": [
                    {
                        "address": "aws_db_instance.main",
                        "type": "aws_db_instance",
                        "name": "main",
                        "change": {
                            "actions": ["delete", "create"],
                            "before": {"db_password": "oldpass", "nested": ["s1", "pub"], "plain_field": "val"},
                            "after": {"db_password": "newpass", "custom_hidden": "secret123", "list_items": ["x", "y"]},
                            "before_sensitive": {"nested": [True, False]},
                            "after_sensitive": {"custom_hidden": True, "list_items": [True, False]},
                            "after_unknown": {"endpoint": True},
                        },
                    }
                ],
                "output_changes": {
                    "api_token": {"actions": ["create"], "after": "tok-value", "after_sensitive": False},
                    "public_url": {"actions": ["create"], "after": "https://example.invalid", "after_sensitive": False},
                    "obj_out": {"actions": ["update"], "after": {"secret_field": "raw"}, "after_sensitive": False},
                },
            }),
            encoding="utf-8",
        )

        out_json = self.tmp / "summary.json"
        out_md = self.tmp / "summary.md"
        res = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "analyze-plan.py"),
                "--plan-json", str(plan_file),
                "--output-json", str(out_json),
                "--output-markdown", str(out_md),
                "--fail-on-destructive",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)
        summary = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertTrue(summary["has_destructive_changes"])
        self.assertEqual(summary["metrics"]["replace"], 1)
        after_redacted = summary["resources"][0]["redacted_after"]
        self.assertEqual(after_redacted["db_password"], "(sensitive value redacted)")
        self.assertEqual(after_redacted["custom_hidden"], "(sensitive value redacted)")
        self.assertEqual(after_redacted["list_items"], ["(sensitive value redacted)", "y"])
        md_text = out_md.read_text(encoding="utf-8")
        self.assertNotIn("newpass", md_text)
        self.assertNotIn("secret123", md_text)
        self.assertNotIn("tok-value", md_text)
        self.assertIn("Destructive Actions Detected", md_text)

    def test_audit_consumer_fleet_local_remote_drift_and_cli(self):
        # Missing config & workflows cases
        empty_repo = self.tmp / "empty-repo"
        empty_repo.mkdir()
        validator = REPO_ROOT / "scripts" / "validate-consumer.py"
        r1 = audit_fleet.audit_local_consumer(empty_repo, "aws", validator)
        self.assertFalse(r1["passed"])
        self.assertIn("Missing infraflow.config.yaml", r1["errors"])

        no_wf_repo = self.tmp / "no-wf"
        no_wf_repo.mkdir()
        (no_wf_repo / "infraflow.config.yaml").write_text("adapter: aws\nplatform_sha: " + "a" * 40 + "\n", encoding="utf-8")
        r2 = audit_fleet.audit_local_consumer(no_wf_repo, "aws", validator)
        self.assertFalse(r2["passed"])
        self.assertIn("Missing .github/workflows directory", r2["errors"])

        # Real consumer fixture audit
        networking_fixture = REPO_ROOT / "fixtures" / "consumers" / "networking"
        r_fix = audit_fleet.audit_local_consumer(networking_fixture, "aws", validator)
        self.assertTrue(r_fix["config_present"])
        self.assertTrue(r_fix["workflows_present"])

        # Drift severity calculation rules
        self.assertEqual(audit_fleet.calculate_drift_severity({"governance_workflow_invoked": False, "passed": True}, "a" * 40), "CRITICAL")
        self.assertEqual(audit_fleet.calculate_drift_severity({"governance_workflow_invoked": True, "passed": True, "config_sha": "main"}, "a" * 40), "CRITICAL")
        self.assertEqual(audit_fleet.calculate_drift_severity({"governance_workflow_invoked": True, "passed": True, "config_sha": "b" * 40}, "a" * 40), "HIGH")
        self.assertEqual(audit_fleet.calculate_drift_severity({"governance_workflow_invoked": True, "passed": True, "config_sha": "a" * 40, "errors": ["warn"]}, "a" * 40), "HIGH")
        self.assertEqual(audit_fleet.calculate_drift_severity({"governance_workflow_invoked": True, "passed": True, "config_sha": "a" * 40, "errors": []}, "a" * 40), "NONE")

        # Mocked remote ruleset queries (enforced vs inaccessible)
        with mock.patch.object(audit_fleet.subprocess, "run") as mock_run:
            mock_run.side_effect = [
                mock.Mock(returncode=0, stdout='[{"id": 42}]', stderr=""),
                mock.Mock(returncode=0, stdout='{"required_status_checks": {"contexts": ["ci"]}}', stderr=""),
                mock.Mock(returncode=0, stdout='[{"status": "completed", "conclusion": "success", "url": "https://example.invalid/run/1"}]', stderr=""),
            ]
            rs = audit_fleet.audit_remote_rulesets("TM-threemavithana", "infraflow-consumer-networking")
            self.assertTrue(rs["rulesets_active"])
            self.assertEqual(rs["ruleset_ids"], [42])
            self.assertEqual(rs["server_side_status"], "enforced")
            self.assertEqual(rs["required_status_checks"], ["ci"])
            self.assertIsNotNone(rs["latest_ci_run"])

        # CLI audit-consumer-fleet.py targeting missing directory exits 1 cleanly
        res_cli = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "audit-consumer-fleet.py"), "--json", str(self.tmp / "no-such-repo")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_cli.returncode, 1)
        payload = json.loads(res_cli.stdout)
        self.assertFalse(payload["compliant"])
        self.assertEqual(payload["total_repositories"], 1)


if __name__ == "__main__":
    unittest.main()
