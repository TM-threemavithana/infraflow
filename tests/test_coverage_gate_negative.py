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

    def _valid_payload(
        self,
        num_statements: int = 100,
        covered_lines: int = 80,
        num_branches: int = 20,
        covered_branches: int = 16,
    ) -> dict:
        missing_lines = num_statements - covered_lines
        missing_branches = num_branches - covered_branches
        stmt_pct = (100.0 * covered_lines / num_statements) if num_statements else 100.0
        branch_pct = (100.0 * covered_branches / num_branches) if num_branches else 100.0
        comb_pct = 100.0 * (covered_lines + covered_branches) / (num_statements + num_branches)
        return {
            "meta": {
                "format": 3,
                "version": "7.16.2",
                "branch_coverage": True,
                "show_contexts": False,
            },
            "files": {
                "pkg/mod.py": {
                    "summary": {
                        "num_statements": num_statements,
                        "covered_lines": covered_lines,
                        "missing_lines": missing_lines,
                        "num_branches": num_branches,
                        "covered_branches": covered_branches,
                        "missing_branches": missing_branches,
                        "percent_statements_covered": stmt_pct,
                        "percent_branches_covered": branch_pct,
                        "percent_covered": comb_pct,
                    }
                }
            },
            "totals": {
                "num_statements": num_statements,
                "covered_lines": covered_lines,
                "missing_lines": missing_lines,
                "num_branches": num_branches,
                "covered_branches": covered_branches,
                "missing_branches": missing_branches,
                "percent_statements_covered": stmt_pct,
                "percent_branches_covered": branch_pct,
                "percent_covered": comb_pct,
            },
        }

    def _assert_rejected(self, payload_obj_or_raw, expected_substr: str = "", min_cov: float = 75.0, metric: str = "combined"):
        path = self.tmp / f"case_{abs(hash(str(payload_obj_or_raw)))}.json"
        if isinstance(payload_obj_or_raw, str):
            path.write_text(payload_obj_or_raw, encoding="utf-8")
        else:
            path.write_text(json.dumps(payload_obj_or_raw), encoding="utf-8")
        ok, _, errs = runner_mod.evaluate_coverage_gate(str(path), min_coverage=min_cov, metric=metric)
        self.assertFalse(ok, f"Expected failure for payload: {payload_obj_or_raw}")
        self.assertTrue(errs, "Expected non-empty error list")
        if expected_substr:
            self.assertTrue(
                any(expected_substr.lower() in e.lower() for e in errs),
                f"Expected '{expected_substr}' in errors {errs}",
            )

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

        # 3. Missing totals / zero statements fail closed
        self._assert_rejected({"files": self._valid_payload()["files"]}, "missing 'totals'")

        zero_stmts = self._valid_payload()
        zero_stmts["totals"].update({
            "num_statements": 0,
            "covered_lines": 0,
            "missing_lines": 0,
            "percent_statements_covered": 0.0,
            "percent_covered": 0.0,
        })
        self._assert_rejected(zero_stmts, ">= 1")

        # 4. Below-threshold fails closed and --verify-coverage-json agrees
        low_payload = self._valid_payload(num_statements=100, covered_lines=70, num_branches=20, covered_branches=10)
        low_cov = self.tmp / "low.json"
        low_cov.write_text(json.dumps(low_payload), encoding="utf-8")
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

    def test_consistency_validation_rejects_tampered_and_contradictory_reports(self):
        # 1. Claimed 100% coverage with zero covered statements
        fake_100 = self._valid_payload(num_statements=100, covered_lines=0, num_branches=20, covered_branches=0)
        fake_100["totals"]["percent_statements_covered"] = 100.0
        fake_100["totals"]["percent_branches_covered"] = 100.0
        fake_100["totals"]["percent_covered"] = 100.0
        self._assert_rejected(fake_100, "inconsistent", min_cov=75.0)

        # 2. Negative counts across statement and branch counters
        for field in ("num_statements", "covered_lines", "missing_lines", "num_branches", "covered_branches", "missing_branches"):
            neg = self._valid_payload()
            neg["totals"][field] = -1
            self._assert_rejected(neg, field)

        # 3. Covered counts exceeding totals
        over_stmt = self._valid_payload(num_statements=10, covered_lines=10, num_branches=4, covered_branches=2)
        over_stmt["totals"]["covered_lines"] = 11
        self._assert_rejected(over_stmt, "covered_lines")

        over_br = self._valid_payload(num_statements=10, covered_lines=8, num_branches=4, covered_branches=4)
        over_br["totals"]["covered_branches"] = 5
        self._assert_rejected(over_br, "covered_branches")

        # 4. Fractional and boolean counts rejected
        for bad_val in (True, False, 10.5, "10"):
            for field in ("num_statements", "covered_lines", "missing_lines", "num_branches", "covered_branches", "missing_branches"):
                bad_cnt = self._valid_payload()
                bad_cnt["totals"][field] = bad_val
                self._assert_rejected(bad_cnt, "integer")

        # 5. Missing required branch evidence rejected for combined metric
        no_meta_branch = self._valid_payload()
        no_meta_branch["meta"]["branch_coverage"] = False
        self._assert_rejected(no_meta_branch, "branch instrumentation evidence")

        no_meta_obj = self._valid_payload()
        del no_meta_obj["meta"]
        self._assert_rejected(no_meta_obj, "branch instrumentation evidence")

        for br_field in ("num_branches", "covered_branches", "missing_branches", "percent_branches_covered"):
            missing_br = self._valid_payload()
            del missing_br["totals"][br_field]
            self._assert_rejected(missing_br, br_field)

        # 6. Inconsistent missing counts rejected
        bad_miss_lines = self._valid_payload(num_statements=100, covered_lines=80, num_branches=20, covered_branches=16)
        bad_miss_lines["totals"]["missing_lines"] = 19
        self._assert_rejected(bad_miss_lines, "missing_lines")

        bad_miss_br = self._valid_payload(num_statements=100, covered_lines=80, num_branches=20, covered_branches=16)
        bad_miss_br["totals"]["missing_branches"] = 5
        self._assert_rejected(bad_miss_br, "missing_branches")

        # 7. NaN and Infinity percentages rejected (valid JSON tokens emitted by Python or hand-crafted strings)
        for token in ("NaN", "Infinity", "-Infinity"):
            raw_nan = json.dumps(self._valid_payload()).replace(
                f'"percent_covered": {self._valid_payload()["totals"]["percent_covered"]}',
                f'"percent_covered": {token}',
            )
            self._assert_rejected(raw_nan, "finite")

        out_of_range = self._valid_payload()
        out_of_range["totals"]["percent_covered"] = 100.5
        self._assert_rejected(out_of_range, "out-of-range")

        # 8. Subtle reported vs calculated percentage mismatch (exceeding rounding tolerance)
        inconsistent_comb = self._valid_payload(num_statements=100, covered_lines=70, num_branches=20, covered_branches=10)
        # Actual combined is 66.6667%; claiming 75.50% must fail even though threshold is 75.0%
        inconsistent_comb["totals"]["percent_covered"] = 75.5
        self._assert_rejected(inconsistent_comb, "inconsistent percent_covered", min_cov=75.0)

        inconsistent_stmt = self._valid_payload(num_statements=100, covered_lines=80, num_branches=20, covered_branches=16)
        inconsistent_stmt["totals"]["percent_statements_covered"] = 85.0
        self._assert_rejected(inconsistent_stmt, "inconsistent percent_statements_covered")

        inconsistent_br = self._valid_payload(num_statements=100, covered_lines=80, num_branches=20, covered_branches=16)
        inconsistent_br["totals"]["percent_branches_covered"] = 90.0
        self._assert_rejected(inconsistent_br, "inconsistent percent_branches_covered")

        # 9. Missing or empty files inventory rejected
        no_files = self._valid_payload()
        del no_files["files"]
        self._assert_rejected(no_files, "files")

        empty_files = self._valid_payload()
        empty_files["files"] = {}
        self._assert_rejected(empty_files, "files")

        bad_file_entry = self._valid_payload()
        bad_file_entry["files"]["pkg/mod.py"] = {}
        self._assert_rejected(bad_file_entry, "summary")

    def test_genuine_coverage_json_with_branches_and_branch_free_modules(self):
        # Generate real coverage.py JSON on a genuinely branch-free module with branch = true
        pkg_bf = self.tmp / "bf_pkg"
        pkg_bf.mkdir()
        (pkg_bf / "__init__.py").write_text("", encoding="utf-8")
        (pkg_bf / "pure.py").write_text(
            "CONST = 10\n"
            "def add_const(val: int) -> int:\n"
            "    return val + CONST\n",
            encoding="utf-8",
        )
        tests_bf = self.tmp / "tests_bf"
        tests_bf.mkdir()
        (tests_bf / "test_pure.py").write_text(
            "import unittest\n"
            "from bf_pkg.pure import add_const\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add_const(5), 15)\n",
            encoding="utf-8",
        )
        rc_bf = self.tmp / "cov_bf.ini"
        rc_bf.write_text("[run]\nbranch = true\nsource = bf_pkg\n", encoding="utf-8")
        reports_bf = self.tmp / "reports_bf"

        env = os.environ.copy()
        env["PYTHONPATH"] = str(self.tmp)
        res = subprocess.run(
            [
                sys.executable, str(RUNNER_PATH),
                "--tests-dir", str(tests_bf),
                "--reports-dir", str(reports_bf),
                "--python-version", "3.12",
                "--coverage",
                "--coverage-rcfile", str(rc_bf),
                "--min-coverage", "100.0",
            ],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"Genuine branch-free coverage run failed:\n{res.stdout}\n{res.stderr}")
        ok, summary, errs = runner_mod.evaluate_coverage_gate(
            str(reports_bf / "coverage.json"),
            min_coverage=100.0,
            metric="combined",
        )
        self.assertTrue(ok, f"Expected pass on genuine branch-free coverage.json: {errs}")
        self.assertEqual(summary["num_branches"], 0)
        self.assertEqual(summary["branch_percent"], 100.0)
        self.assertEqual(summary["combined_percent"], 100.0)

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
