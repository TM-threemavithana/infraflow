"""
Permanent Regression & Negative Verification Suite for the InfraFlow
Python Coverage Gate (scripts/run-python-tests.py).

Verifies fail-closed behavior for:
- Below-threshold statement+branch combined coverage
- Missing, empty, corrupted, or schema-invalid coverage.json evidence
- Zero-statement coverage data
- Failing tests, zero discovered tests, or unexpected skips when coverage is enabled
- Positive end-to-end coverage collection, XML/JSON/HTML/Markdown generation, and gate pass
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER_PATH = REPO_ROOT / "scripts" / "run-python-tests.py"


def load_runner():
    spec = importlib.util.spec_from_file_location("run_python_tests_cov_gate", str(RUNNER_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


runner_mod = load_runner()


class TestCoverageGateAndNegativeScenarios(unittest.TestCase):
    """Verifies fail-closed coverage enforcement and artifact generation."""

    def setUp(self):
        self.tmp_obj = tempfile.TemporaryDirectory(prefix="infraflow-cov-gate-")
        self.tmp = Path(self.tmp_obj.name)

    def tearDown(self):
        self.tmp_obj.cleanup()

    def test_evaluate_coverage_gate_fail_closed_cases(self):
        # 1. Missing coverage JSON fails closed
        ok_miss, _, errs_miss = runner_mod.evaluate_coverage_gate(
            str(self.tmp / "absent.json"),
            min_coverage=75.0,
        )
        self.assertFalse(ok_miss)
        self.assertTrue(any("missing" in e.lower() for e in errs_miss))

        # 2. Corrupted JSON fails closed
        corrupt = self.tmp / "corrupt.json"
        corrupt.write_text("{not-valid-json", encoding="utf-8")
        ok_corrupt, _, errs_corrupt = runner_mod.evaluate_coverage_gate(str(corrupt), min_coverage=75.0)
        self.assertFalse(ok_corrupt)
        self.assertTrue(any("malformed" in e.lower() for e in errs_corrupt))

        # 3. Missing totals / invalid field / zero statements / NaN fails closed
        bad_schema = self.tmp / "bad-schema.json"
        bad_schema.write_text(json.dumps({"files": {}}), encoding="utf-8")
        ok_bs, _, _ = runner_mod.evaluate_coverage_gate(str(bad_schema), min_coverage=75.0)
        self.assertFalse(ok_bs)

        zero_stmts = self.tmp / "zero-stmts.json"
        zero_stmts.write_text(
            json.dumps({"totals": {"num_statements": 0, "covered_lines": 0, "percent_covered": 0.0}}),
            encoding="utf-8",
        )
        ok_zero, _, errs_zero = runner_mod.evaluate_coverage_gate(str(zero_stmts), min_coverage=75.0)
        self.assertFalse(ok_zero)
        self.assertTrue(any("0 statements" in e for e in errs_zero))

        # 4. Below-threshold fails closed
        low_cov = self.tmp / "low.json"
        low_cov.write_text(
            json.dumps({
                "totals": {
                    "num_statements": 100,
                    "covered_lines": 70,
                    "missing_lines": 30,
                    "num_branches": 20,
                    "covered_branches": 10,
                    "missing_branches": 10,
                    "percent_statements_covered": 70.0,
                    "percent_branches_covered": 50.0,
                    "percent_covered": 66.67,
                },
                "files": {"pkg/mod.py": {"summary": {"num_statements": 100, "missing_lines": 30, "num_branches": 20, "percent_covered": 66.67}}},
            }),
            encoding="utf-8",
        )
        ok_low, summary_low, errs_low = runner_mod.evaluate_coverage_gate(str(low_cov), min_coverage=75.0, metric="combined")
        self.assertFalse(ok_low)
        self.assertFalse(summary_low["passed"])
        self.assertEqual(summary_low["combined_percent"], 66.67)
        self.assertTrue(any("below required minimum 75.00%" in e for e in errs_low))

        # 5. CLI --verify-coverage-json fails closed with exit 1 when below threshold or missing
        res_cli_low = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "--verify-coverage-json", str(low_cov), "--min-coverage", "75.0"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_cli_low.returncode, 1)

        res_cli_pass = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "--verify-coverage-json", str(low_cov), "--min-coverage", "66.0"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_cli_pass.returncode, 0)

    def test_isolated_end_to_end_coverage_runner_pass_and_negative_gates(self):
        # Create isolated mini package + tests in temp directory
        pkg_dir = self.tmp / "mypkg"
        pkg_dir.mkdir()
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "logic.py").write_text(
            "def branchy(x: int) -> int:\n"
            "    if x > 0:\n"
            "        return x + 1\n"
            "    return -1\n"
            "def untested_a():\n"
            "    a = 1\n"
            "    b = 2\n"
            "    c = 3\n"
            "    return a + b + c\n",
            encoding="utf-8",
        )

        rcfile = self.tmp / "cov.ini"
        rcfile.write_text(
            "[run]\nbranch = true\nsource = mypkg\nparallel = true\nrelative_files = false\n",
            encoding="utf-8",
        )

        tests_pass = self.tmp / "tests_pass"
        tests_pass.mkdir()
        (tests_pass / "test_sample.py").write_text(
            "import unittest\n"
            "from mypkg.logic import branchy\n"
            "class T(unittest.TestCase):\n"
            "    def test_pos(self):\n"
            "        self.assertEqual(branchy(1), 2)\n",
            encoding="utf-8",
        )

        reports_ok = self.tmp / "reports_ok"
        summary_md = self.tmp / "step_summary.md"

        env = os.environ.copy()
        env["PYTHONPATH"] = str(self.tmp)

        # Case A: Low threshold passes and produces JSON, XML, HTML, and Markdown summary
        res_ok = subprocess.run(
            [
                sys.executable, str(RUNNER_PATH),
                "--tests-dir", str(tests_pass),
                "--reports-dir", str(reports_ok),
                "--python-version", "3.12",
                "--coverage",
                "--coverage-rcfile", str(rcfile),
                "--min-coverage", "30.0",
                "--step-summary", str(summary_md),
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_ok.returncode, 0, f"Expected pass, got:\n{res_ok.stdout}\n{res_ok.stderr}")
        self.assertTrue((reports_ok / "coverage.json").is_file())
        self.assertTrue((reports_ok / "coverage.xml").is_file())
        self.assertTrue((reports_ok / "htmlcov" / "index.html").is_file())
        self.assertTrue(summary_md.is_file())
        rep_json = json.loads((reports_ok / "python-test-report-py3.12.json").read_text(encoding="utf-8"))
        self.assertTrue(rep_json["successful"])
        self.assertTrue(rep_json["coverage"]["passed"])

        # Case B: Strict 99.0% threshold fails closed even when tests pass
        reports_low = self.tmp / "reports_low"
        res_low = subprocess.run(
            [
                sys.executable, str(RUNNER_PATH),
                "--tests-dir", str(tests_pass),
                "--reports-dir", str(reports_low),
                "--python-version", "3.12",
                "--coverage",
                "--coverage-rcfile", str(rcfile),
                "--min-coverage", "99.0",
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_low.returncode, 1)
        rep_low = json.loads((reports_low / "python-test-report-py3.12.json").read_text(encoding="utf-8"))
        self.assertFalse(rep_low["successful"])
        self.assertFalse(rep_low["coverage"]["passed"])

        # Case C: Failing test fails closed even if coverage meets threshold
        tests_fail = self.tmp / "tests_fail"
        tests_fail.mkdir()
        (tests_fail / "test_fail.py").write_text(
            "import unittest\n"
            "from mypkg.logic import branchy\n"
            "class TF(unittest.TestCase):\n"
            "    def test_f(self):\n"
            "        self.assertEqual(branchy(1), 999)\n",
            encoding="utf-8",
        )
        res_fail = subprocess.run(
            [
                sys.executable, str(RUNNER_PATH),
                "--tests-dir", str(tests_fail),
                "--reports-dir", str(self.tmp / "reports_fail"),
                "--python-version", "3.12",
                "--coverage",
                "--coverage-rcfile", str(rcfile),
                "--min-coverage", "10.0",
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_fail.returncode, 1)

        # Case D: Skipped test fails closed under coverage
        tests_skip = self.tmp / "tests_skip"
        tests_skip.mkdir()
        (tests_skip / "test_skip.py").write_text(
            "import unittest\n"
            "class TS(unittest.TestCase):\n"
            "    @unittest.skip('skip')\n"
            "    def test_s(self):\n"
            "        pass\n",
            encoding="utf-8",
        )
        res_skip = subprocess.run(
            [
                sys.executable, str(RUNNER_PATH),
                "--tests-dir", str(tests_skip),
                "--reports-dir", str(self.tmp / "reports_skip"),
                "--python-version", "3.12",
                "--coverage",
                "--coverage-rcfile", str(rcfile),
                "--min-coverage", "0.0",
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_skip.returncode, 1)

        # Case E: Zero tests fails closed under coverage
        tests_empty = self.tmp / "tests_empty"
        tests_empty.mkdir()
        res_empty = subprocess.run(
            [
                sys.executable, str(RUNNER_PATH),
                "--tests-dir", str(tests_empty),
                "--reports-dir", str(self.tmp / "reports_empty"),
                "--python-version", "3.12",
                "--coverage",
                "--coverage-rcfile", str(rcfile),
                "--min-coverage", "0.0",
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res_empty.returncode, 1)


if __name__ == "__main__":
    unittest.main()
