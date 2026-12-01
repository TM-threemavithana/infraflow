"""
Comprehensive Regression Suite for Plan Provenance & Digital Attestation
(scripts/verify-plan-integrity.py).

Covers ECDSA P-256 key generation, DSSE in-toto provenance signing and strict
pinned verification, revocation lists, tamper/substitution rejection, synthetic
Sigstore attestation bundles, mocked gh CLI verification, legacy G04 manifests,
and CLI subcommands.
"""

import base64
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "verify-plan-integrity.py"


def load_verify_plan_integrity():
    spec = importlib.util.spec_from_file_location("verify_plan_integrity_cov", str(SCRIPT_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vpi = load_verify_plan_integrity()


class TestVerifyPlanIntegrity(unittest.TestCase):
    """High-assurance regression tests for scripts/verify-plan-integrity.py."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-vpi-test-")
        self.tmp = Path(self.tmp_obj.name)
        self.plan_json = self.tmp / "plan.json"
        self.plan_json.write_text(
            json.dumps({"format_version": "1.2", "resource_changes": []}),
            encoding="utf-8",
        )
        self.plan_bin = self.tmp / "tfplan"
        self.plan_bin.write_bytes(b"binary-tfplan-payload-v1")
        self.priv_key = self.tmp / "keys" / "signer.pem"
        self.pub_key = self.tmp / "keys" / "signer.pub.pem"

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_compute_sha256_and_missing_file(self):
        digest = vpi.compute_sha256(str(self.plan_json))
        self.assertEqual(len(digest), 64)
        with self.assertRaises(FileNotFoundError):
            vpi.compute_sha256(str(self.tmp / "missing.json"))

    def test_generate_keypair_permissions_and_fingerprint(self):
        _, _, fp = vpi.generate_keypair(str(self.priv_key), str(self.pub_key))
        self.assertTrue(self.priv_key.is_file())
        self.assertTrue(self.pub_key.is_file())
        self.assertEqual(len(fp), 64)
        mode = stat.S_IMODE(os.stat(self.priv_key).st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(fp, vpi.compute_key_fingerprint(self.pub_key.read_bytes()))

    def test_load_fingerprint_list_string_and_file(self):
        self.assertEqual(vpi.load_fingerprint_list(None), set())
        self.assertEqual(vpi.load_fingerprint_list("AA11, bb22 , "), {"aa11", "bb22"})
        fp_file = self.tmp / "fps.txt"
        fp_file.write_text("# header comment\n  ABCD \n\nef01\n", encoding="utf-8")
        self.assertEqual(vpi.load_fingerprint_list(str(fp_file)), {"abcd", "ef01"})

    def test_sign_and_verify_provenance_happy_paths_and_env_key(self):
        _, _, fp = vpi.generate_keypair(str(self.priv_key), str(self.pub_key))
        prov_path = self.tmp / "prov.json"
        envelope, key_id = vpi.sign_provenance(
            plan_json_path=str(self.plan_json),
            plan_file_path=str(self.plan_bin),
            private_key_path=str(self.priv_key),
            repository="TM-threemavithana/infraflow",
            commit_sha="A" * 40,
            run_id="1234",
            actor="ci-bot",
            workflow="reusable-tf-plan.yml",
            terraform_version="1.6.6",
            policy_result="passed",
            signing_tier="preview",
            output_path=str(prov_path),
        )
        self.assertEqual(key_id, fp)
        self.assertEqual(envelope["payloadType"], vpi.PROVENANCE_PAYLOAD_TYPE)

        ok, errs = vpi.verify_provenance(
            provenance_path=str(prov_path),
            trusted_public_key_path=str(self.pub_key),
            trusted_keyids=fp,
            plan_json_path=str(self.plan_json),
            plan_file_path=str(self.plan_bin),
            expected_repository="TM-threemavithana/infraflow",
            expected_commit_sha="a" * 40,
            expected_workflow="reusable-tf-plan.yml",
        )
        self.assertTrue(ok, f"Unexpected verification errors: {errs}")
        self.assertEqual(errs, [])

        # Also verify via trusted_keyids without trusted_public_key_path (embedded key validated against allowlist)
        ok_allowlist, errs_allowlist = vpi.verify_provenance(
            provenance_path=str(prov_path),
            trusted_keyids=fp,
            plan_json_path=str(self.plan_json),
        )
        self.assertTrue(ok_allowlist, f"Allowlist verification failed: {errs_allowlist}")

        # Verify signing via INFRAFLOW_SIGNING_KEY env var and ephemeral fallback
        prov_env = self.tmp / "prov-env.json"
        with mock.patch.dict(os.environ, {"INFRAFLOW_SIGNING_KEY": self.priv_key.read_text(encoding="utf-8")}):
            _, env_fp = vpi.sign_provenance(
                plan_json_path=str(self.plan_json),
                output_path=str(prov_env),
            )
        self.assertEqual(env_fp, fp)

        with mock.patch.dict(os.environ, {"INFRAFLOW_SIGNING_KEY": ""}):
            env_ephemeral, eph_fp = vpi.sign_provenance(plan_json_path=str(self.plan_json))
        self.assertEqual(len(eph_fp), 64)
        self.assertIn("signatures", env_ephemeral)

        with self.assertRaises(FileNotFoundError):
            vpi.sign_provenance(plan_json_path=str(self.tmp / "nope.json"))

    def test_verify_provenance_rejects_forgery_unpinned_revoked_and_mismatches(self):
        _, _, fp = vpi.generate_keypair(str(self.priv_key), str(self.pub_key))
        rogue_priv = self.tmp / "rogue.pem"
        rogue_pub = self.tmp / "rogue.pub.pem"
        _, _, rogue_fp = vpi.generate_keypair(str(rogue_priv), str(rogue_pub))

        prov_path = self.tmp / "prov.json"
        vpi.sign_provenance(
            plan_json_path=str(self.plan_json),
            plan_file_path=str(self.plan_bin),
            private_key_path=str(self.priv_key),
            repository="org/repo",
            commit_sha="1" * 40,
            workflow="wf.yml",
            policy_result="failed",
            signing_tier="preview",
            output_path=str(prov_path),
        )

        # Missing / invalid JSON / malformed envelope checks
        for bad_name, content in [
            ("missing.json", None),
            ("corrupt.json", "{not-json"),
            ("bad_type.json", json.dumps({"payloadType": "wrong", "signatures": [{"sig": "x"}]})),
            ("no_sigs.json", json.dumps({"payloadType": vpi.PROVENANCE_PAYLOAD_TYPE, "signatures": []})),
            ("no_sig_field.json", json.dumps({"payloadType": vpi.PROVENANCE_PAYLOAD_TYPE, "signatures": [{}]})),
            ("bad_b64.json", json.dumps({"payloadType": vpi.PROVENANCE_PAYLOAD_TYPE, "payload": "!!!", "signatures": [{"sig": "!!!"}]})),
        ]:
            target = self.tmp / bad_name
            if content is not None:
                target.write_text(content, encoding="utf-8")
            ok, errs = vpi.verify_provenance(str(target), trusted_public_key_path=str(self.pub_key))
            self.assertFalse(ok, f"Expected rejection for {bad_name}")
            self.assertTrue(errs)

        # Unpinned key substitution refusal
        ok, errs = vpi.verify_provenance(str(prov_path), enforce_trusted_signer=True)
        self.assertFalse(ok)
        self.assertTrue(any("unpinned public key" in e for e in errs))

        # Trusted public key not in trusted_keyids allowlist
        ok, errs = vpi.verify_provenance(
            str(prov_path),
            trusted_public_key_path=str(self.pub_key),
            trusted_keyids=rogue_fp,
        )
        self.assertFalse(ok)
        self.assertTrue(any("Untrusted public key file" in e for e in errs))

        # Pinned public key fingerprint mismatch with envelope keyid
        ok, errs = vpi.verify_provenance(
            str(prov_path),
            trusted_public_key_path=str(rogue_pub),
        )
        self.assertFalse(ok)
        self.assertTrue(any("does not match pinned trusted public key" in e for e in errs))

        # Candidate public key outside allowlist
        ok, errs = vpi.verify_provenance(
            str(prov_path),
            candidate_public_key_path=str(rogue_pub),
            trusted_keyids=fp,
        )
        self.assertFalse(ok)
        self.assertTrue(any("not in the trusted signers allowlist" in e for e in errs))

        # Revoked key fingerprint
        ok, errs = vpi.verify_provenance(
            str(prov_path),
            trusted_public_key_path=str(self.pub_key),
            revoked_keyids=fp,
        )
        self.assertFalse(ok)
        self.assertTrue(any("Revoked signer key" in e for e in errs))

        # Forged signature detection
        forged = json.loads(prov_path.read_text(encoding="utf-8"))
        forged["signatures"][0]["sig"] = base64.b64encode(b"forged-bytes").decode("ascii")
        forged_path = self.tmp / "forged.json"
        forged_path.write_text(json.dumps(forged), encoding="utf-8")
        ok, errs = vpi.verify_provenance(str(forged_path), trusted_public_key_path=str(self.pub_key))
        self.assertFalse(ok)
        self.assertTrue(any("Digital signature verification FAILED" in e for e in errs))

        # Tampered digests, repo, commit, workflow, policy=failed, production tier requirement
        altered_plan = self.tmp / "altered.json"
        altered_plan.write_text('{"changed": true}', encoding="utf-8")
        altered_bin = self.tmp / "altered.tfplan"
        altered_bin.write_bytes(b"tampered-bin")
        ok, errs = vpi.verify_provenance(
            provenance_path=str(prov_path),
            trusted_public_key_path=str(self.pub_key),
            plan_json_path=str(altered_plan),
            plan_file_path=str(altered_bin),
            expected_repository="other/repo",
            expected_commit_sha="2" * 40,
            expected_workflow="other.yml",
            require_production_signer=True,
        )
        self.assertFalse(ok)
        joined = "\n".join(errs)
        for marker in [
            "Plan JSON digest mismatch",
            "Binary plan file digest mismatch",
            "Repository mismatch",
            "Commit SHA mismatch",
            "Workflow identity mismatch",
            "Policy evaluation failure",
            "Untrusted signing tier",
            "Unauthorized production signer",
        ]:
            self.assertIn(marker, joined)

    def test_plan_manifest_and_sigstore_bundle_verification(self):
        manifest_path = self.tmp / "plan-manifest.json"
        bundle_path = self.tmp / "bundle.json"

        manifest = vpi.generate_plan_manifest(
            plan_json_path=str(self.plan_json),
            plan_file_path=str(self.plan_bin),
            repository="TM-threemavithana/infraflow",
            commit_sha="b" * 40,
            run_id="99",
            actor="alice",
            workflow="reusable-tf-plan.yml",
            terraform_version="1.6.6",
            security_decision="passed",
            output_path=str(manifest_path),
        )
        self.assertEqual(manifest["schema_version"], vpi.MANIFEST_SCHEMA_VERSION)

        vpi.create_attestation_bundle(
            manifest_path=str(manifest_path),
            repository="TM-threemavithana/infraflow",
            workflow="reusable-tf-plan.yml",
            commit_sha="b" * 40,
            output_path=str(bundle_path),
        )

        ok, errs = vpi.verify_attestation(
            manifest_path=str(manifest_path),
            bundle_path=str(bundle_path),
            plan_json_path=str(self.plan_json),
            plan_file_path=str(self.plan_bin),
            expected_repository="TM-threemavithana/infraflow",
            expected_commit_sha="B" * 40,
            expected_workflow="reusable-tf-plan.yml",
        )
        self.assertTrue(ok, f"Attestation verification errors: {errs}")

        # Production signer enforcement rejects synthetic offline bundle without use_gh_cli
        ok_prod, errs_prod = vpi.verify_attestation(
            manifest_path=str(manifest_path),
            bundle_path=str(bundle_path),
            require_production_signer=True,
        )
        self.assertFalse(ok_prod)
        self.assertTrue(any("--use-gh-cli" in e for e in errs_prod))

        # Mocked gh attestation verify: success, empty attestations, failure exit, FileNotFoundError
        with mock.patch.object(vpi.subprocess, "run") as mock_run:
            mock_run.return_value = mock.Mock(returncode=0, stdout='[{"verificationResult":{}}]', stderr="")
            ok_gh, errs_gh = vpi.verify_attestation(
                manifest_path=str(manifest_path),
                bundle_path=str(bundle_path),
                expected_repository="TM-threemavithana/infraflow",
                expected_commit_sha="b" * 40,
                signer_workflow="TM-threemavithana/infraflow/.github/workflows/reusable-tf-plan.yml",
                signer_digest="c" * 40,
                use_gh_cli=True,
                require_production_signer=True,
            )
            self.assertTrue(ok_gh, f"Mocked gh attestation failed: {errs_gh}")

            mock_run.return_value = mock.Mock(returncode=0, stdout="[]", stderr="")
            ok_empty, errs_empty = vpi.verify_attestation(str(manifest_path), use_gh_cli=True)
            self.assertFalse(ok_empty)
            self.assertTrue(any("no valid attestations" in e for e in errs_empty))

            mock_run.return_value = mock.Mock(returncode=1, stdout="", stderr="invalid OIDC subject")
            ok_fail, errs_fail = vpi.verify_attestation(str(manifest_path), use_gh_cli=True)
            self.assertFalse(ok_fail)
            self.assertTrue(any("invalid OIDC subject" in e for e in errs_fail))

            mock_run.side_effect = FileNotFoundError("gh")
            ok_missing_gh, errs_missing_gh = vpi.verify_attestation(str(manifest_path), use_gh_cli=True)
            self.assertFalse(ok_missing_gh)
            self.assertTrue(any("'gh' CLI tool not found" in e for e in errs_missing_gh))

        # Bundle tamper & mismatch checks
        bad_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        bad_bundle["mediaType"] = "application/wrong"
        bad_bundle["dsseEnvelope"]["payloadType"] = "text/plain"
        bad_bundle_path = self.tmp / "bad-bundle.json"
        bad_bundle_path.write_text(json.dumps(bad_bundle), encoding="utf-8")
        ok_b, errs_b = vpi.verify_attestation(str(manifest_path), bundle_path=str(bad_bundle_path))
        self.assertFalse(ok_b)
        self.assertGreaterEqual(len(errs_b), 2)

        # Subject digest mismatch when manifest modified after bundle creation
        manifest_mod = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_mod["metadata"]["security_decision"] = "failed"
        mod_manifest_path = self.tmp / "mod-manifest.json"
        mod_manifest_path.write_text(json.dumps(manifest_mod), encoding="utf-8")
        ok_m, errs_m = vpi.verify_attestation(
            manifest_path=str(mod_manifest_path),
            bundle_path=str(bundle_path),
            plan_json_path=str(self.tmp / "absent.json"),
            plan_file_path=str(self.tmp / "absent.tfplan"),
            expected_repository="wrong/repo",
            expected_commit_sha="f" * 40,
            expected_workflow="other.yml",
            cert_oidc_issuer="https://custom.issuer.example",
        )
        self.assertFalse(ok_m)
        self.assertTrue(any("Attestation subject digest mismatch" in e for e in errs_m))
        self.assertTrue(any("OIDC issuer mismatch" in e for e in errs_m))

    def test_legacy_manifest_and_cli_commands(self):
        legacy_manifest = vpi.generate_manifest(
            plan_json_path=str(self.plan_json),
            plan_file_path=str(self.plan_bin),
            repository="org/legacy",
            commit_sha="d" * 40,
            terraform_version="1.6.6",
        )
        legacy_path = self.tmp / "legacy.json"
        legacy_path.write_text(json.dumps(legacy_manifest), encoding="utf-8")

        ok, errs = vpi.verify_manifest(
            str(legacy_path),
            str(self.plan_json),
            str(self.plan_bin),
            expected_repository="org/legacy",
            expected_commit_sha="D" * 40,
            expected_terraform_version="1.6.6",
        )
        self.assertTrue(ok, f"Legacy verify failed: {errs}")

        ok_bad, errs_bad = vpi.verify_manifest(
            str(legacy_path),
            str(self.tmp / "missing-plan.json"),
            str(self.tmp / "missing.tfplan"),
            expected_repository="wrong/repo",
            expected_commit_sha="e" * 40,
            expected_terraform_version="1.5.0",
        )
        self.assertFalse(ok_bad)
        self.assertGreaterEqual(len(errs_bad), 4)

        # CLI subprocess tests covering __main__ and all major subcommands
        cli_priv = self.tmp / "cli.pem"
        cli_pub = self.tmp / "cli.pub.pem"
        cli_pub_out = self.tmp / "exported.pub.pem"
        cli_prov = self.tmp / "cli-prov.json"
        cli_man = self.tmp / "cli-manifest.json"
        cli_bun = self.tmp / "cli-bundle.json"
        cli_leg = self.tmp / "cli-legacy.json"

        commands_ok = [
            ["generate-keypair", "--private-key", str(cli_priv), "--public-key", str(cli_pub)],
            ["compute-fingerprint", "--public-key", str(cli_pub)],
            [
                "sign-provenance", "--plan-json", str(self.plan_json), "--plan-file", str(self.plan_bin),
                "--private-key", str(cli_priv), "--public-key-out", str(cli_pub_out),
                "--repository", "org/cli", "--commit-sha", "f" * 40, "--output", str(cli_prov),
            ],
            [
                "verify-provenance", "--provenance", str(cli_prov), "--trusted-public-key", str(cli_pub_out),
                "--plan-json", str(self.plan_json), "--plan-file", str(self.plan_bin),
                "--expected-repository", "org/cli", "--expected-commit-sha", "f" * 40,
            ],
            ["generate", "--plan-json", str(self.plan_json), "--output", str(cli_leg)],
            ["verify", "--manifest", str(cli_leg), "--plan-json", str(self.plan_json)],
            ["generate-manifest", "--plan-json", str(self.plan_json), "--plan-file", str(self.plan_bin), "--output", str(cli_man)],
            ["create-bundle", "--manifest", str(cli_man), "--output", str(cli_bun)],
            ["verify-attestation", "--manifest", str(cli_man), "--bundle", str(cli_bun), "--plan-json", str(self.plan_json)],
        ]
        for args in commands_ok:
            res = subprocess.run([sys.executable, str(SCRIPT_PATH)] + args, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"CLI command failed: {args}\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}")

        # Negative CLI exit codes
        bad_res = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "verify-provenance", "--provenance", str(cli_prov)],
            capture_output=True, text=True,
        )
        self.assertEqual(bad_res.returncode, 1)


if __name__ == "__main__":
    unittest.main()
