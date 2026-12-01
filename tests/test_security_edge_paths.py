"""
Regression Suite for Security Edge Paths across InfraFlow CLI, Fleet Auditor CLI,
and Distributed Locking Engine.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from infraflow import cli as infraflow_cli
from infraflow import locking

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestInfraflowCLISecurityAndDiagnostics(unittest.TestCase):
    """Covers PolicyErrorEnhancer, PathValidator, SecretSanitizer, PlatformDoctor, drift, upgrade."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-sec-edge-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_secret_sanitizer_and_path_validator_edge_cases(self):
        self.assertEqual(infraflow_cli.SecretSanitizer.sanitize_text(""), "")
        aws_key_sample = "AKIA" + "IOSFODNN7EXAMPLE"
        secret_sample = "abcdef" + "1234567890"
        sanitized = infraflow_cli.SecretSanitizer.sanitize_obj({
            "msg": "Authorization: Bearer supersecrettoken12345",
            "nested": [aws_key_sample, 42],
            "tuple_val": (f"aws_secret_access_key = {secret_sample}",),
        })
        self.assertNotIn("supersecrettoken12345", sanitized["msg"])
        self.assertNotIn(aws_key_sample, sanitized["nested"][0])
        self.assertIsInstance(sanitized["tuple_val"], tuple)

        with self.assertRaises((infraflow_cli.SecurityValidationError, ValueError)):
            infraflow_cli.PathValidator.validate_file(Path("bad\0path"))
        with self.assertRaises(infraflow_cli.SecurityValidationError):
            infraflow_cli.PathValidator.validate_file(self.tmp / "nonexistent.tf")

        f = self.tmp / "ok.tf"
        f.write_text("# ok", encoding="utf-8")
        sym = self.tmp / "sym.tf"
        sym.symlink_to(f)
        with self.assertRaises(infraflow_cli.SecurityValidationError):
            infraflow_cli.PathValidator.validate_file(sym)
        with self.assertRaises(infraflow_cli.SecurityValidationError):
            infraflow_cli.PathValidator.validate_directory(self.tmp / "no-such-dir")

        # PolicyErrorEnhancer JSON + stdout parsers
        conftest_json = json.dumps([{
            "filename": str(f),
            "failures": [{"msg": "missing mandatory 'tags' block on azurerm_storage_account.sa"}],
            "warnings": [{"msg": "Custom warning"}],
        }])
        parsed_json = infraflow_cli.PolicyErrorEnhancer.parse_conftest_json(conftest_json, default_file=str(f))
        self.assertEqual(len(parsed_json), 1)
        self.assertEqual(infraflow_cli.PolicyErrorEnhancer.parse_conftest_json("{bad"), [])
        parsed_txt = infraflow_cli.PolicyErrorEnhancer.parse_conftest_stdout(
            "FAIL - main.tf - azure.storage - Azure min_tls_version violation",
            default_file=str(f),
        )
        self.assertTrue(any("AZURE-SEC-TLS-001" == v.policy_id for v in parsed_txt))

    def test_policy_error_enhancer_kb_fallback_and_source_line_lookup(self):
        tf_file = self.tmp / "main.tf"
        tf_file.write_text(
            'resource "azurerm_storage_account" "bad_sa" {\n'
            '  min_tls_version = "TLS1_0"\n'
            '}\n',
            encoding="utf-8",
        )
        v_known = infraflow_cli.PolicyErrorEnhancer.enhance_violation(
            "Resource 'azurerm_storage_account.bad_sa' must enforce min_tls_version = 'TLS1_2'",
            namespace="azure.storage",
            file_path=str(tf_file),
        )
        self.assertEqual(v_known.policy_id, "AZURE-SEC-TLS-001")
        self.assertEqual(v_known.severity, "HIGH")
        self.assertEqual(v_known.line, 1)

        v_unknown = infraflow_cli.PolicyErrorEnhancer.enhance_violation(
            "Custom deny on azurerm_storage_account.bad_sa attribute",
            namespace="custom.rules",
            file_path=str(tf_file),
        )
        self.assertEqual(v_unknown.policy_id, "CUSTOM-RULES-POLICY-ERR")
        self.assertEqual(v_unknown.severity, "HIGH")
        self.assertEqual(v_unknown.line, 1)

    def test_platform_doctor_missing_binaries_and_cli_drift_upgrade(self):
        doctor = infraflow_cli.PlatformDoctor(REPO_ROOT)
        with mock.patch.object(infraflow_cli, "find_binary", return_value=None):
            tf_chk = doctor._check_terraform()
            git_chk = doctor._check_git()
            conf_chk = doctor._check_conftest()
            tfl_chk = doctor._check_tflint()
            trv_chk = doctor._check_trivy()
            act_chk = doctor._check_actionlint()
            ziz_chk = doctor._check_zizmor()
        self.assertEqual(tf_chk.status, "FAIL")
        self.assertEqual(git_chk.status, "FAIL")
        self.assertEqual(conf_chk.status, "FAIL")
        self.assertEqual(tfl_chk.status, "WARNING")
        self.assertEqual(trv_chk.status, "WARNING")
        self.assertEqual(act_chk.status, "WARNING")
        self.assertEqual(ziz_chk.status, "WARNING")

        # Validate OPA policy path using real plan json fixture or temp JSON
        input_json = self.tmp / "input.json"
        input_json.write_text(json.dumps({"resource_changes": []}), encoding="utf-8")
        with mock.patch.object(infraflow_cli, "find_binary", return_value=None):
            rc_no_conftest = infraflow_cli.main(["validate", "--input", str(input_json)])
        self.assertEqual(rc_no_conftest, infraflow_cli.EXIT_ERROR)

        # CLI drift detection against clean fixture snapshots (text and json)
        exp_snap = REPO_ROOT / "fixtures" / "drift" / "aws-expected-state.json"
        obs_clean = REPO_ROOT / "fixtures" / "drift" / "aws-observed-clean.json"
        if exp_snap.is_file() and obs_clean.is_file():
            rc_drift = infraflow_cli.main([
                "drift", "--expected", str(exp_snap), "--observed", str(obs_clean),
                "--adapter", "aws", "--json",
            ])
            self.assertEqual(rc_drift, infraflow_cli.EXIT_OK)

        # Missing drift files raises SecurityValidationError -> returns EXIT_SECURITY
        self.assertEqual(
            infraflow_cli.main(["drift", "--expected", str(self.tmp / "e.json"), "--observed", str(self.tmp / "o.json")]),
            infraflow_cli.EXIT_SECURITY,
        )


class TestFleetAuditorDefaultScanAndLockingSecurity(unittest.TestCase):
    """Covers audit-consumer-fleet default 3-consumer path and locking security edge cases."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-lock-audit-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_audit_consumer_fleet_default_root_and_remote_mock(self):
        script = REPO_ROOT / "scripts" / "audit-consumer-fleet.py"
        fleet_root = self.tmp / "fleet"
        fleet_root.mkdir()
        # Copy fixtures only for networking & application, leave data-platform missing to exercise both branches
        import shutil
        shutil.copytree(REPO_ROOT / "fixtures" / "consumers" / "networking", fleet_root / "infraflow-consumer-networking")
        shutil.copytree(REPO_ROOT / "fixtures" / "consumers" / "application", fleet_root / "infraflow-consumer-application")

        # Execute with --fleet-root and --platform-dir via module main() mocking remote gh calls
        import importlib.util
        spec = importlib.util.spec_from_file_location("audit_fleet_def_cov", str(script))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        fake_remote = {
            "rulesets_active": True,
            "ruleset_ids": [1],
            "branch_protection_active": False,
            "required_status_checks": ["check"],
            "server_side_status": "enforced",
            "latest_ci_run": {"status": "completed", "conclusion": "success", "url": "https://example.invalid/1"},
            "details": "1 active ruleset(s)",
        }
        buf = io.StringIO()
        with mock.patch.object(mod, "audit_remote_rulesets", return_value=fake_remote), \
             mock.patch.object(sys, "argv", [
                 str(script),
                 "--fleet-root", str(fleet_root),
                 "--platform-dir", str(REPO_ROOT),
                 "--check-remote",
             ]), \
             mock.patch("sys.stdout", buf):
            with self.assertRaises(SystemExit) as ctx:
                mod.main()
        self.assertEqual(ctx.exception.code, 1)  # data-platform missing -> NON-COMPLIANT
        out_txt = buf.getvalue()
        self.assertIn("infraflow-consumer-data-platform", out_txt)
        self.assertIn("Server-Side Protection: Active", out_txt)

    def test_locking_tamper_secret_rejection_and_mock_driver_failures(self):
        # Secret injection in metadata rejected cleanly
        with self.assertRaises(locking.SecurityViolationError):
            locking.check_metadata_secrets({"actor": "ci", "aws_secret_access_key": "AKIA" + "IOSFODNN7EXAMPLE"})

        lock_dir = self.tmp / "locks"
        driver = locking.LocalFSDriver(base_dir=lock_dir)
        mgr = locking.LockManager(driver)
        key = "aws:app:staging"
        h = mgr.acquire_lock(key=key, owner_identity={"actor": "runner-1"}, purpose="apply", ttl_seconds=60)

        # Verify tampering with lock file breaks integrity SHA check on inspect/release
        lock_files = list(lock_dir.glob("*.lock.json"))
        self.assertEqual(len(lock_files), 1)
        data = json.loads(lock_files[0].read_text(encoding="utf-8"))
        data["descriptor"]["purpose"] = "tampered"
        lock_files[0].write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(locking.LockError):
            driver.inspect(key)

        # MockDistributedDriver corruption, partition & stale owner simulation
        md = locking.MockDistributedDriver()
        mmgr = locking.LockManager(md)
        mh = mmgr.acquire_lock(key="gcp:data:dev", owner_identity={"actor": "runner-2"}, purpose="plan", ttl_seconds=60)
        res_bad_id = md.release("gcp:data:dev", "wrong-lock-id", "runner-2", mh.fencing_token, mh.lease_generation)
        self.assertFalse(res_bad_id.success)
        self.assertEqual(res_bad_id.error_code, "STALE_OWNER")
        res_bad_tok = md.release("gcp:data:dev", mh.lock_id, "runner-2", mh.fencing_token + 99, mh.lease_generation)
        self.assertFalse(res_bad_tok.success)
        self.assertEqual(res_bad_tok.error_code, "STALE_FENCING_TOKEN")
        res_bad_gen = md.release("gcp:data:dev", mh.lock_id, "runner-2", mh.fencing_token, mh.lease_generation + 5)
        self.assertFalse(res_bad_gen.success)
        self.assertEqual(res_bad_gen.error_code, "LEASE_GENERATION_MISMATCH")

        md.simulate_partition(True)
        with self.assertRaises(locking.UncertainOutcomeError):
            md.release("gcp:data:dev", mh.lock_id, "runner-2", mh.fencing_token, mh.lease_generation)
        md.simulate_partition(False)
        mmgr.release_lock(mh)

        md.inject_corrupted_metadata("gcp:data:corrupt")
        with self.assertRaises(locking.LockError):
            md.inspect("gcp:data:corrupt")


if __name__ == "__main__":
    unittest.main()
