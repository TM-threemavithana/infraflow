"""
Regression Suite for KMS Plan Envelope CLI, Fleet Upgrade Planner & Drift Engine,
and InfraFlow CLI Handler / Wrapper Paths.
"""

import builtins
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

from infraflow import cli as infraflow_cli
from infraflow.locking import LocalFSDriver, LockManager

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_script(name: str, filename: str):
    path = REPO_ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


kms_env = load_script("kms_envelope_cov", "kms-envelope.py")
fleet_up = load_script("plan_fleet_upgrade_cov", "plan-fleet-upgrade.py")


class TestKMSEnvelopeCLIAndHelpers(unittest.TestCase):
    """Covers KMS KEK loading, symlink defense, and all CLI subcommands."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-kms-cov-")
        self.tmp = Path(self.tmp_obj.name)
        self.plan_bin = self.tmp / "plan.tfplan"
        self.plan_bin.write_bytes(b"terraform-binary-plan-mock-contents-123456")

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_kek_loading_and_safety_rejections(self):
        with self.assertRaises(kms_env.EnvelopeSchemaError):
            kms_env.canonicalize_aad("not-a-dict")  # type: ignore[arg-type]

        target = self.tmp / "real.bin"
        target.write_bytes(b"data")
        sym = self.tmp / "link.bin"
        sym.symlink_to(target)
        with self.assertRaises(kms_env.EnvelopeError):
            kms_env.safe_read_file(str(sym))
        with self.assertRaises(FileNotFoundError):
            kms_env.safe_read_file(str(self.tmp / "missing.bin"))

        # Load KEK from 64-char hex file, 32 raw bytes file, and 32 raw bytes with whitespace boundaries
        raw_kek = os.urandom(32)
        raw_file = self.tmp / "raw.kek"
        raw_file.write_bytes(raw_kek)
        self.assertEqual(kms_env.load_kek(kek_file=str(raw_file)), raw_kek)

        edge_kek = b"\n\r" + (b"\x42" * 28) + b" \t"
        edge_file = self.tmp / "edge.kek"
        edge_file.write_bytes(edge_kek)
        self.assertEqual(kms_env.load_kek(kek_file=str(edge_file)), edge_kek)

        hex_file = self.tmp / "hex.kek"
        hex_file.write_text(raw_kek.hex(), encoding="utf-8")
        self.assertEqual(kms_env.load_kek(kek_file=str(hex_file)), raw_kek)

        bad_file = self.tmp / "bad.kek"
        bad_file.write_bytes(b"too-short")
        with self.assertRaises(kms_env.EnvelopeKeyError):
            kms_env.load_kek(kek_file=str(bad_file))
        with self.assertRaises(kms_env.EnvelopeKeyError):
            kms_env.load_kek(kek_file=str(raw_file), kek_hex=raw_kek.hex())
        with self.assertRaises(kms_env.EnvelopeKeyError):
            kms_env.load_kek(kek_hex="abcd")
        with self.assertRaises(kms_env.EnvelopeKeyError):
            kms_env.load_kek()

    def test_kms_envelope_cli_roundtrip_and_negative_mismatches(self):
        script = str(REPO_ROOT / "scripts" / "kms-envelope.py")
        kek_file = self.tmp / "test.kek"
        env_file = self.tmp / "plan.enc.json"
        dec_file = self.tmp / "decrypted.tfplan"

        # No subcommand -> exit 2
        res_empty = subprocess.run([sys.executable, script], capture_output=True, text=True)
        self.assertEqual(res_empty.returncode, 2)

        # generate-kek --print-hex
        res_kek = subprocess.run(
            [sys.executable, script, "generate-kek", "--output-kek", str(kek_file), "--print-hex"],
            capture_output=True, text=True,
        )
        self.assertEqual(res_kek.returncode, 0, res_kek.stderr)
        self.assertIn("KEK Hex:", res_kek.stdout)

        # encrypt
        commit_sha = "a" * 40
        res_enc = subprocess.run(
            [
                sys.executable, script, "encrypt",
                "--plan-file", str(self.plan_bin),
                "--output-envelope", str(env_file),
                "--kek-file", str(kek_file),
                "--repo", "TM-threemavithana/infraflow",
                "--commit", commit_sha,
                "--environment", "production",
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(res_enc.returncode, 0, res_enc.stderr)
        enc_summary = json.loads(res_enc.stdout)
        digest = enc_summary["plan_digest"]

        # verify-envelope pass and mismatches
        res_ver = subprocess.run(
            [
                sys.executable, script, "verify-envelope",
                "--envelope-file", str(env_file),
                "--expected-repo", "TM-threemavithana/infraflow",
                "--expected-commit", commit_sha,
                "--expected-environment", "production",
                "--expected-digest", digest,
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(res_ver.returncode, 0, res_ver.stderr)

        for mismatch_flag in [
            ["--expected-repo", "other/repo"],
            ["--expected-commit", "b" * 40],
            ["--expected-environment", "staging"],
            ["--expected-digest", "0" * 64],
        ]:
            bad_ver = subprocess.run(
                [sys.executable, script, "verify-envelope", "--envelope-file", str(env_file)] + mismatch_flag,
                capture_output=True, text=True,
            )
            self.assertEqual(bad_ver.returncode, 1)

        # decrypt pass & context mismatch fail
        res_dec = subprocess.run(
            [
                sys.executable, script, "decrypt",
                "--envelope-file", str(env_file),
                "--output-plan", str(dec_file),
                "--kek-file", str(kek_file),
                "--expected-repo", "TM-threemavithana/infraflow",
                "--expected-commit", commit_sha,
                "--expected-environment", "production",
                "--expected-digest", digest,
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(res_dec.returncode, 0, res_dec.stderr)
        self.assertEqual(dec_file.read_bytes(), self.plan_bin.read_bytes())

        bad_dec = subprocess.run(
            [
                sys.executable, script, "decrypt",
                "--envelope-file", str(env_file),
                "--output-plan", str(dec_file),
                "--kek-file", str(kek_file),
                "--expected-repo", "evil/repo",
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(bad_dec.returncode, 1)


class TestPlanFleetUpgradeCLIAndDrift(unittest.TestCase):
    """Covers manifest validation, consumer drift inspection, compatibility, and CLI modes."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-fleet-cov-")
        self.tmp = Path(self.tmp_obj.name)
        self.cand_sha = "a1" * 20
        self.roll_sha = "b2" * 20
        self.fleet_root = self.tmp / "fleet"
        self.fleet_root.mkdir()
        self.platform_dir = self.tmp / "platform"
        wf_dir = self.platform_dir / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "reusable-tf-governance.yml").write_text("name: gov\n", encoding="utf-8")
        (wf_dir / "reusable-tf-aws.yml").write_text("outputs:\n  status:\n    description: ok\n", encoding="utf-8")

        # Create aligned canary consumer clone
        self.consumer_dir = self.fleet_root / "infraflow-consumer-networking"
        c_wf = self.consumer_dir / ".github" / "workflows"
        c_wf.mkdir(parents=True)
        (self.consumer_dir / "infraflow.config.yaml").write_text(
            f'consumer_id: "consumer-net"\n'
            f'adapter: "aws"\n'
            f'platform_sha: "{self.roll_sha}"\n'
            f'security_controls:\n  enforce_mandatory_scanners: true\n',
            encoding="utf-8",
        )
        (c_wf / "ci.yml").write_text(
            f"jobs:\n"
            f"  gov:\n    uses: TM-threemavithana/infraflow/.github/workflows/reusable-tf-governance.yml@{self.roll_sha}\n"
            f"  aws:\n    uses: TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@{self.roll_sha}\n",
            encoding="utf-8",
        )

        self.manifest_path = self.tmp / "manifest.yaml"
        self.manifest_path.write_text(
            yaml.safe_dump({
                "schema_version": "1.0",
                "platform": {
                    "repository": "TM-threemavithana/infraflow",
                    "candidate_sha": self.cand_sha,
                    "known_good_rollback_sha": self.roll_sha,
                },
                "consumers": [
                    {
                        "consumer_id": "consumer-net",
                        "repository": "TM-threemavithana/infraflow-consumer-networking",
                        "adapter": "aws",
                        "workload_type": "networking",
                        "current_sha": self.roll_sha,
                        "target_sha": self.cand_sha,
                        "rollback_sha": self.roll_sha,
                        "upgrade_role": "canary",
                    }
                ],
                "workflow_contracts": {
                    "aws": {"workflow": "reusable-tf-aws.yml", "mandatory_outputs": ["status"]}
                },
            }),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_manifest_validation_and_compatibility_errors(self):
        with self.assertRaises(fleet_up.ManifestValidationError):
            fleet_up.load_manifest(self.tmp / "missing.yaml")

        bad_manifest = self.tmp / "bad.yaml"
        bad_manifest.write_text("just-a-string", encoding="utf-8")
        with self.assertRaises(fleet_up.ManifestValidationError):
            fleet_up.load_manifest(bad_manifest)

        empty_consumers = self.tmp / "empty-consumers.yaml"
        empty_consumers.write_text("schema_version: '1.0'\nplatform: {}\nconsumers: []\n", encoding="utf-8")
        with self.assertRaises(fleet_up.ManifestValidationError):
            fleet_up.load_manifest(empty_consumers)

        # Drift inspection edge cases
        entry = {"consumer_id": "bad", "repository": "org/bad", "adapter": "aws"}
        self.assertTrue(fleet_up.inspect_consumer_repo(self.tmp / "nope", entry)["drift_detected"])

        drifted = self.tmp / "drifted"
        (drifted / ".github" / "workflows").mkdir(parents=True)
        (drifted / "infraflow.config.yaml").write_text("adapter: azure\nplatform_sha: " + "a" * 40 + "\n", encoding="utf-8")
        (drifted / ".github" / "workflows" / "bad.yml").write_text(
            "on: pull_request_target\npermissions: write-all\n"
            "jobs:\n  x:\n    permissions:\n      id-token: write\n"
            "    uses: TM-threemavithana/infraflow/.github/workflows/reusable-tf-governance.yml@main\n",
            encoding="utf-8",
        )
        rep = fleet_up.inspect_consumer_repo(drifted, entry)
        self.assertTrue(rep["drift_detected"])
        self.assertFalse(rep["triggers_compliant"])
        self.assertFalse(rep["permissions_compliant"])
        self.assertGreaterEqual(len(rep["drift_details"]), 5)

        # Compatibility missing dir / missing workflow / missing output
        m = fleet_up.load_manifest(self.manifest_path)
        self.assertEqual(fleet_up.check_platform_compatibility(self.platform_dir, m), [])
        issues = fleet_up.check_platform_compatibility(self.tmp / "no-platform", m)
        self.assertTrue(issues)

    def test_fleet_upgrade_cli_modes_json_and_text(self):
        script = str(REPO_ROOT / "scripts" / "plan-fleet-upgrade.py")
        base_args = [
            sys.executable, script,
            "--manifest", str(self.manifest_path),
            "--fleet-root", str(self.fleet_root),
            "--platform-dir", str(self.platform_dir),
        ]

        # Test list, inventory, compatibility, check-drift, plan in both text and --json
        for flag in ["--list", "--inventory", "--compatibility", "--check-drift", "--plan"]:
            r_txt = subprocess.run(base_args + [flag], capture_output=True, text=True)
            self.assertEqual(r_txt.returncode, 0, f"{flag} text failed: {r_txt.stderr}")
            r_json = subprocess.run(base_args + [flag, "--json"], capture_output=True, text=True)
            self.assertEqual(r_json.returncode, 0, f"{flag} json failed: {r_json.stderr}")

        # Apply canary upgrade and verify file update, then rollback
        r_apply = subprocess.run(base_args + ["--apply", "--stage", "canary"], capture_output=True, text=True)
        self.assertEqual(r_apply.returncode, 0, r_apply.stderr)
        self.assertIn(self.cand_sha, (self.consumer_dir / "infraflow.config.yaml").read_text(encoding="utf-8"))

        r_rb = subprocess.run(base_args + ["--rollback", "--consumer", "consumer-net", "--json"], capture_output=True, text=True)
        self.assertEqual(r_rb.returncode, 0, r_rb.stderr)
        self.assertTrue(json.loads(r_rb.stdout)["success"])
        self.assertIn(self.roll_sha, (self.consumer_dir / "infraflow.config.yaml").read_text(encoding="utf-8"))


class TestInfraflowCLIAndWrapperCoverage(unittest.TestCase):
    """Covers infraflow/cli.py error/edge branches and scripts/infraflow-cli.py wrapper."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-cli-cov-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_wrapper_script_execution(self):
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "infraflow-cli.py"), "--version"],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("infraflow version", res.stdout)

    def test_cli_lock_inspect_and_error_branches(self):
        lock_dir = self.tmp / "locks"
        lock_dir.mkdir()
        key = "aws:networking:dev"

        # Unlocked text and JSON
        self.assertEqual(
            infraflow_cli.main(["lock", "inspect", key, "--lock-dir", str(lock_dir)]),
            infraflow_cli.EXIT_OK,
        )
        self.assertEqual(
            infraflow_cli.main(["lock", "inspect", key, "--lock-dir", str(lock_dir), "--json"]),
            infraflow_cli.EXIT_OK,
        )

        # Acquire a lock and inspect active lock (human + json)
        mgr = LockManager(LocalFSDriver(base_dir=lock_dir))
        handle = mgr.acquire_lock(key=key, owner_identity={"actor": "owner-1"}, purpose="apply", ttl_seconds=60)
        try:
            self.assertEqual(
                infraflow_cli.main(["lock", "inspect", key, "--lock-dir", str(lock_dir)]),
                infraflow_cli.EXIT_OK,
            )
            self.assertEqual(
                infraflow_cli.main(["lock", "inspect", key, "--lock-dir", str(lock_dir), "--json"]),
                infraflow_cli.EXIT_OK,
            )
        finally:
            mgr.release_lock(handle)

        # Missing lock action returns EXIT_ERROR
        self.assertEqual(infraflow_cli.main(["lock"]), infraflow_cli.EXIT_ERROR)

    def test_cli_init_register_and_doctor_strict_edges(self):
        # Missing --name in non-interactive init returns EXIT_ERROR
        fake_stdin = mock.Mock()
        fake_stdin.isatty.return_value = False
        with mock.patch.object(sys, "stdin", fake_stdin):
            self.assertEqual(infraflow_cli.main(["init"]), infraflow_cli.EXIT_ERROR)

        # Interactive init with mocked inputs
        out_dir = self.tmp / "scaffolded"
        answers = iter(["interactive-app", "4", "dev", "platform", "application", str(out_dir)])
        with mock.patch.object(builtins, "input", side_effect=lambda _: next(answers)):
            rc = infraflow_cli.main(["init", "--interactive"])
        self.assertEqual(rc, infraflow_cli.EXIT_OK)
        self.assertTrue((out_dir / "infraflow.config.yaml").is_file())

        # Security rejection in init (--consumer-id traversal) returns EXIT_SECURITY
        rc_sec = infraflow_cli.main(["init", "--name", "../evil", "--output-dir", str(self.tmp / "evil")])
        self.assertEqual(rc_sec, infraflow_cli.EXIT_SECURITY)

        # Register missing config returns EXIT_ERROR
        orig_cwd = os.getcwd()
        try:
            os.chdir(self.tmp)
            self.assertEqual(infraflow_cli.main(["register"]), infraflow_cli.EXIT_ERROR)
        finally:
            os.chdir(orig_cwd)

        # Validate missing manifest / malformed manifest (--json and text)
        bad_manifest = self.tmp / "bad-manifest.yaml"
        bad_manifest.write_text("bad: [yaml", encoding="utf-8")
        self.assertEqual(infraflow_cli.main(["validate", "--manifest", str(bad_manifest), "--json"]), infraflow_cli.EXIT_ERROR)
        self.assertEqual(infraflow_cli.main(["validate", "--manifest", str(bad_manifest)]), infraflow_cli.EXIT_ERROR)

        # Doctor --strict converts WARNING checks into EXIT_ERROR
        fake_checks = [infraflow_cli.DiagnosticCheck(id="mock_warn", name="MockWarn", status="WARNING", details="warn", remediation="fix")]
        with mock.patch.object(infraflow_cli.PlatformDoctor, "run_all_checks", return_value=fake_checks):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc_non_strict = infraflow_cli.main(["doctor"])
                rc_strict = infraflow_cli.main(["doctor", "--strict"])
        self.assertEqual(rc_non_strict, infraflow_cli.EXIT_OK)
        self.assertEqual(rc_strict, infraflow_cli.EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
