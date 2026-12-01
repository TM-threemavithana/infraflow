#!/usr/bin/env python3
"""
InfraFlow CI Python Test Discovery, Precision Accounting & Coverage Runner

Discovers and executes unittest suites with exact accounting of discovered,
run, passed, failed, error, skipped, expected failure, and unexpected success counts.
Optionally captures statement and branch coverage (including subprocesses and
multiprocessing workers), emits JSON/XML/HTML/Markdown reports, and enforces a
fail-closed minimum coverage gate.
"""

import argparse
import glob
import json
import math
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_COVERAGE_METRIC = "combined"
COVERAGE_PERCENT_TOLERANCE = 0.005


class PrecisionTestResult(unittest.TextTestResult):
    """Custom TestResult subclass recording individual successful test cases."""

    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.successes = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.successes.append(test)


class PrecisionTestRunner(unittest.TextTestRunner):
    """Custom TextTestRunner configured with PrecisionTestResult."""

    resultclass = PrecisionTestResult


def _validate_int_field(
    mapping: Dict[str, Any], field: str, context: str, *, minimum: int = 0
) -> Tuple[Optional[int], Optional[str]]:
    """Validates a required non-boolean integer field with a lower bound."""
    if field not in mapping:
        return None, f"Missing required integer field '{context}.{field}' in coverage report."
    val = mapping[field]
    if isinstance(val, bool) or not isinstance(val, int):
        return None, f"Field '{context}.{field}' must be an integer (not {type(val).__name__})."
    if val < minimum:
        return None, f"Field '{context}.{field}' must be >= {minimum}, got {val}."
    return val, None


def _validate_percent_field(
    mapping: Dict[str, Any], field: str, context: str
) -> Tuple[Optional[float], Optional[str]]:
    """Validates a required finite numeric percentage within [0.0, 100.0]."""
    if field not in mapping:
        return None, f"Missing required percentage field '{context}.{field}' in coverage report."
    val = mapping[field]
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        return None, f"Field '{context}.{field}' must be a finite number."
    fval = float(val)
    if fval < 0.0 or fval > 100.0:
        return None, f"Out-of-range percentage '{context}.{field}': {fval}"
    return fval, None


def _validate_file_inventory(data: Dict[str, Any]) -> Tuple[int, Optional[str]]:
    """Validates that the coverage report contains a non-empty valid files inventory."""
    files_map = data.get("files")
    if not isinstance(files_map, dict) or not files_map:
        return 0, "Invalid or empty 'files' inventory in coverage report."

    for fname, entry in files_map.items():
        if not isinstance(fname, str) or not fname.strip():
            return 0, "Coverage 'files' inventory contains an empty or non-string file path."
        if not isinstance(entry, dict) or not isinstance(entry.get("summary"), dict):
            return 0, f"Coverage entry for '{fname}' is missing a valid 'summary' object."
        fs = entry["summary"]
        f_stmts, err = _validate_int_field(fs, "num_statements", f"files[{fname}].summary", minimum=0)
        if err or f_stmts is None:
            return 0, err
        f_cov, err = _validate_int_field(fs, "covered_lines", f"files[{fname}].summary", minimum=0)
        if err or f_cov is None:
            return 0, err
        if f_cov > f_stmts:
            return 0, f"Coverage entry '{fname}' covered_lines ({f_cov}) exceeds num_statements ({f_stmts})."

    return len(files_map), None


def evaluate_coverage_gate(
    coverage_json_path: str,
    min_coverage: Optional[float] = None,
    metric: str = DEFAULT_COVERAGE_METRIC,
) -> Tuple[bool, Dict[str, Any], List[str]]:
    """
    Validates generated coverage.json schema and mathematical consistency fail-closed,
    and enforces minimum coverage against independently calculated coverage.

    metric:
      - "combined": 100 * (covered_lines + covered_branches) / (num_statements + num_branches)
      - "statement": 100 * covered_lines / num_statements
    """
    errors: List[str] = []
    path = Path(coverage_json_path)

    if metric not in ("combined", "statement"):
        return False, {}, [f"Unsupported coverage metric '{metric}'. Expected 'combined' or 'statement'."]

    if not path.is_file():
        return False, {}, [f"Coverage evidence file missing or not a file: {coverage_json_path}"]

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {}, [f"Malformed coverage JSON at '{coverage_json_path}': {exc}"]

    if not isinstance(data, dict) or not isinstance(data.get("totals"), dict):
        return False, {}, [f"Invalid coverage JSON schema in '{coverage_json_path}': missing 'totals' object."]

    files_measured, inv_err = _validate_file_inventory(data)
    if inv_err:
        return False, {}, [inv_err]

    totals = data["totals"]

    num_statements, err = _validate_int_field(totals, "num_statements", "totals", minimum=1)
    if err or num_statements is None:
        return False, {}, [err or "Invalid totals.num_statements"]

    covered_lines, err = _validate_int_field(totals, "covered_lines", "totals", minimum=0)
    if err or covered_lines is None:
        return False, {}, [err or "Invalid totals.covered_lines"]
    if covered_lines > num_statements:
        return False, {}, [
            f"Inconsistent statement counts: covered_lines ({covered_lines}) > num_statements ({num_statements})."
        ]

    missing_lines, err = _validate_int_field(totals, "missing_lines", "totals", minimum=0)
    if err or missing_lines is None:
        return False, {}, [err or "Invalid totals.missing_lines"]
    if missing_lines != (num_statements - covered_lines):
        return False, {}, [
            f"Inconsistent missing_lines ({missing_lines}) != num_statements ({num_statements}) - covered_lines ({covered_lines})."
        ]

    reported_stmt_pct, err = _validate_percent_field(totals, "percent_statements_covered", "totals")
    if err or reported_stmt_pct is None:
        return False, {}, [err or "Invalid totals.percent_statements_covered"]

    calc_stmt_pct = 100.0 * covered_lines / num_statements
    if abs(reported_stmt_pct - calc_stmt_pct) > COVERAGE_PERCENT_TOLERANCE:
        return False, {}, [
            f"Inconsistent percent_statements_covered ({reported_stmt_pct:.4f}%) != "
            f"calculated ({calc_stmt_pct:.4f}%)."
        ]

    meta = data.get("meta")
    has_branch_meta = isinstance(meta, dict) and (meta.get("branch_coverage") is True)
    has_branch_fields = any(
        k in totals for k in ("num_branches", "covered_branches", "missing_branches", "percent_branches_covered")
    )

    if metric == "combined" and not has_branch_meta:
        return False, {}, [
            "Missing required branch instrumentation evidence: 'meta.branch_coverage' must be true for combined coverage."
        ]

    if metric == "combined" or has_branch_fields or has_branch_meta:
        num_branches, err = _validate_int_field(totals, "num_branches", "totals", minimum=0)
        if err or num_branches is None:
            return False, {}, [err or "Invalid totals.num_branches"]

        covered_branches, err = _validate_int_field(totals, "covered_branches", "totals", minimum=0)
        if err or covered_branches is None:
            return False, {}, [err or "Invalid totals.covered_branches"]
        if covered_branches > num_branches:
            return False, {}, [
                f"Inconsistent branch counts: covered_branches ({covered_branches}) > num_branches ({num_branches})."
            ]

        missing_branches, err = _validate_int_field(totals, "missing_branches", "totals", minimum=0)
        if err or missing_branches is None:
            return False, {}, [err or "Invalid totals.missing_branches"]
        if missing_branches != (num_branches - covered_branches):
            return False, {}, [
                f"Inconsistent missing_branches ({missing_branches}) != num_branches ({num_branches}) - covered_branches ({covered_branches})."
            ]

        reported_branch_pct, err = _validate_percent_field(totals, "percent_branches_covered", "totals")
        if err or reported_branch_pct is None:
            return False, {}, [err or "Invalid totals.percent_branches_covered"]

        # Branch-free code under branch=true has num_branches == 0, covered == 0, and 100.0% per coverage.py
        calc_branch_pct = (100.0 * covered_branches / num_branches) if num_branches > 0 else 100.0
        if abs(reported_branch_pct - calc_branch_pct) > COVERAGE_PERCENT_TOLERANCE:
            return False, {}, [
                f"Inconsistent percent_branches_covered ({reported_branch_pct:.4f}%) != "
                f"calculated ({calc_branch_pct:.4f}%)."
            ]
    else:
        num_branches = 0
        covered_branches = 0
        missing_branches = 0
        calc_branch_pct = 100.0

    reported_combined_pct, err = _validate_percent_field(totals, "percent_covered", "totals")
    if err or reported_combined_pct is None:
        return False, {}, [err or "Invalid totals.percent_covered"]

    calc_combined_pct = 100.0 * (covered_lines + covered_branches) / (num_statements + num_branches)
    if abs(reported_combined_pct - calc_combined_pct) > COVERAGE_PERCENT_TOLERANCE:
        return False, {}, [
            f"Inconsistent percent_covered ({reported_combined_pct:.4f}%) != "
            f"calculated ({calc_combined_pct:.4f}%)."
        ]

    measured_pct = calc_combined_pct if metric == "combined" else calc_stmt_pct

    metrics_summary: Dict[str, Any] = {
        "metric": metric,
        "threshold": min_coverage,
        "measured_percent": round(measured_pct, 2),
        "statement_percent": round(calc_stmt_pct, 2),
        "branch_percent": round(calc_branch_pct, 2),
        "combined_percent": round(calc_combined_pct, 2),
        "num_statements": num_statements,
        "covered_lines": covered_lines,
        "missing_lines": missing_lines,
        "num_branches": num_branches,
        "covered_branches": covered_branches,
        "missing_branches": missing_branches,
        "files_measured": files_measured,
    }

    if min_coverage is not None:
        if isinstance(min_coverage, bool) or not isinstance(min_coverage, (int, float)) or not math.isfinite(min_coverage) or min_coverage < 0.0 or min_coverage > 100.0:
            errors.append(f"Invalid minimum coverage threshold: {min_coverage}")
        elif measured_pct < min_coverage:
            errors.append(
                f"Coverage gate FAILED: measured {metric} coverage is {measured_pct:.2f}%, "
                f"below required minimum {min_coverage:.2f}%."
            )

    passed = len(errors) == 0
    metrics_summary["passed"] = passed
    return passed, metrics_summary, errors


def _format_coverage_markdown(cov_summary: Dict[str, Any], cov_json_path: Path) -> str:
    """Renders a concise Markdown summary suitable for GITHUB_STEP_SUMMARY."""
    threshold = cov_summary.get("threshold")
    thresh_str = f">= {threshold:.2f}%" if threshold is not None else "N/A (report only)"
    status_str = "PASS" if cov_summary.get("passed") else "FAIL"

    lines = [
        "### InfraFlow Python Test Coverage Summary",
        "",
        f"- **Gate Status**: **{status_str}** (Metric: `{cov_summary['metric']}`, Threshold: `{thresh_str}`)",
        f"- **Combined (Statement + Branch) Coverage**: **{cov_summary['combined_percent']:.2f}%**",
        f"- **Statement Coverage**: **{cov_summary['statement_percent']:.2f}%** "
        f"({cov_summary['covered_lines']} / {cov_summary['num_statements']} statements)",
        f"- **Branch Coverage**: **{cov_summary['branch_percent']:.2f}%** "
        f"({cov_summary['covered_branches']} / {cov_summary['num_branches']} branches)",
        f"- **Files Measured**: {cov_summary['files_measured']} (`infraflow/` + `scripts/`, excluding `tests/*` and `scripts/run_azure_negative_tests.py`)",
        "",
    ]

    try:
        data = json.loads(cov_json_path.read_text(encoding="utf-8"))
        files_map = data.get("files", {})
        if isinstance(files_map, dict) and files_map:
            lines.extend([
                "<details>",
                "<summary>Per-module coverage breakdown</summary>",
                "",
                "| Module | Statements | Missed | Branches | Combined % |",
                "|---|---|---|---|---|",
            ])
            for fname in sorted(files_map):
                fs = files_map[fname].get("summary", {})
                lines.append(
                    f"| `{fname}` | {fs.get('num_statements', 0)} | {fs.get('missing_lines', 0)} | "
                    f"{fs.get('num_branches', 0)} | {fs.get('percent_covered', 0.0):.2f}% |"
                )
            lines.extend(["", "</details>", ""])
    except Exception:
        pass

    return "\n".join(lines)


def _prepare_subprocess_hook(sitehook_dir: Path) -> None:
    """Writes a silent sitecustomize.py hook so child Python processes record coverage shards."""
    hook_code = (
        "try:\n"
        "    import coverage\n"
        "    coverage.process_startup()\n"
        "except Exception:\n"
        "    pass\n"
    )
    (sitehook_dir / "sitecustomize.py").write_text(hook_code, encoding="utf-8")


def _cleanup_stale_coverage_outputs(reports_dir: Path) -> None:
    """Removes prior coverage outputs in reports_dir before running a fresh suite."""
    for rel in ("coverage.json", "coverage.xml", ".coverage"):
        target = reports_dir / rel
        if target.exists():
            target.unlink()
    html_dir = reports_dir / "htmlcov"
    if html_dir.exists():
        shutil.rmtree(html_dir, ignore_errors=True)


def run_suite(
    tests_dir: str,
    reports_dir: str,
    python_version: str,
    *,
    enable_coverage: bool = False,
    min_coverage: Optional[float] = None,
    coverage_metric: str = DEFAULT_COVERAGE_METRIC,
    coverage_rcfile: Optional[str] = None,
    step_summary_file: Optional[str] = None,
) -> int:
    os.makedirs(reports_dir, exist_ok=True)
    log_file = os.path.join(reports_dir, f"python-test-py{python_version}.log")
    json_file = os.path.join(reports_dir, f"python-test-report-py{python_version}.json")
    reports_path = Path(reports_dir).resolve()

    cov_mod = None
    cov_instance = None
    cov_temp_obj: Optional[tempfile.TemporaryDirectory] = None
    cov_shards_dir: Optional[Path] = None
    rcfile_path: Optional[Path] = None
    saved_env: Dict[str, Optional[str]] = {}

    if enable_coverage:
        try:
            import coverage as _coverage
            cov_mod = _coverage
        except ImportError as exc:
            print(f"::error::coverage package is unavailable when coverage enforcement is enabled: {exc}", file=sys.stderr)
            return 1

        _cleanup_stale_coverage_outputs(reports_path)
        repo_root = Path(__file__).resolve().parent.parent
        rcfile_path = Path(coverage_rcfile).resolve() if coverage_rcfile else (repo_root / "pyproject.toml").resolve()
        if not rcfile_path.is_file():
            print(f"::error::Coverage configuration file not found: {rcfile_path}", file=sys.stderr)
            return 1

        cov_temp_obj = tempfile.TemporaryDirectory(prefix="infraflow-cov-")
        cov_temp_root = Path(cov_temp_obj.name)
        cov_shards_dir = cov_temp_root / "shards"
        cov_shards_dir.mkdir(parents=True, exist_ok=True)
        sitehook_dir = cov_temp_root / "sitehook"
        sitehook_dir.mkdir(parents=True, exist_ok=True)
        _prepare_subprocess_hook(sitehook_dir)

        shard_data_file = cov_shards_dir / ".coverage"
        env_updates = {
            "COVERAGE_PROCESS_START": str(rcfile_path),
            "COVERAGE_FILE": str(shard_data_file),
            "PYTHONPATH": (
                f"{sitehook_dir}{os.pathsep}{os.environ['PYTHONPATH']}"
                if os.environ.get("PYTHONPATH")
                else f"{sitehook_dir}{os.pathsep}{repo_root}"
            ),
        }
        for k, v in env_updates.items():
            saved_env[k] = os.environ.get(k)
            os.environ[k] = v

        cov_instance = cov_mod.Coverage(config_file=str(rcfile_path), data_file=str(shard_data_file))
        cov_instance.start()

    try:
        loader = unittest.TestLoader()
        suite = loader.discover(tests_dir, top_level_dir=tests_dir, pattern="test_*.py")
        discovered = suite.countTestCases()

        with open(log_file, "w", encoding="utf-8") as f_log:
            runner = PrecisionTestRunner(stream=f_log, verbosity=2)
            result = runner.run(suite)
    finally:
        if cov_instance is not None:
            cov_instance.stop()
            cov_instance.save()
        for k, old_val in saved_env.items():
            if old_val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old_val

    tests_run = result.testsRun
    successful_tests = len(result.successes)
    failures = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)
    expected_failures = len(result.expectedFailures)
    unexpected_successes = len(result.unexpectedSuccesses)

    # Acceptance condition: strictly all discovered tests run, zero failures/errors/skips/xfails/xpasses
    tests_ok = (
        discovered > 0
        and tests_run == discovered
        and failures == 0
        and errors == 0
        and skipped == 0
        and expected_failures == 0
        and unexpected_successes == 0
        and successful_tests == tests_run
    )

    cov_summary: Optional[Dict[str, Any]] = None
    cov_errors: List[str] = []
    cov_ok = True

    if enable_coverage and cov_mod is not None and cov_shards_dir is not None and rcfile_path is not None:
        cov_ok = False
        try:
            shard_paths = sorted(glob.glob(str(cov_shards_dir / ".coverage*")))
            if not shard_paths:
                cov_errors.append("Coverage collection produced 0 shard data files.")
            else:
                combined_data_file = reports_path / ".coverage"
                combiner = cov_mod.Coverage(config_file=str(rcfile_path), data_file=str(combined_data_file))
                combiner.combine(data_paths=shard_paths, strict=True)
                combiner.save()

                cov_json_path = reports_path / "coverage.json"
                cov_xml_path = reports_path / "coverage.xml"
                cov_html_dir = reports_path / "htmlcov"

                print("-" * 60)
                print("InfraFlow Statement + Branch Coverage Report")
                print("-" * 60)
                combiner.report(file=sys.stdout, show_missing=True)
                combiner.json_report(outfile=str(cov_json_path), pretty_print=True)
                combiner.xml_report(outfile=str(cov_xml_path))
                combiner.html_report(directory=str(cov_html_dir))

                cov_ok, cov_summary, cov_errors = evaluate_coverage_gate(
                    str(cov_json_path),
                    min_coverage=min_coverage,
                    metric=coverage_metric,
                )

                summary_target = step_summary_file or os.environ.get("GITHUB_STEP_SUMMARY")
                if summary_target and cov_summary:
                    md_text = _format_coverage_markdown(cov_summary, cov_json_path)
                    with open(summary_target, "a", encoding="utf-8") as sf:
                        sf.write(md_text + "\n")
        except Exception as exc:
            cov_errors.append(f"Coverage reporting/combination failure: {exc}")
            cov_ok = False
        finally:
            if cov_temp_obj is not None:
                cov_temp_obj.cleanup()
    elif cov_temp_obj is not None:
        cov_temp_obj.cleanup()

    is_successful = tests_ok and cov_ok

    summary: Dict[str, Any] = {
        "python_version": python_version,
        "discovered": discovered,
        "tests_run": tests_run,
        "successful_tests": successful_tests,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "expected_failures": expected_failures,
        "unexpected_successes": unexpected_successes,
        "successful": is_successful,
    }
    if cov_summary is not None:
        summary["coverage"] = cov_summary

    with open(json_file, "w", encoding="utf-8") as f_json:
        json.dump(summary, f_json, indent=2)

    # Human-readable stdout accounting summary
    print("=" * 60)
    print(f"InfraFlow Python Test Execution Accounting (Python {python_version})")
    print("=" * 60)
    print(f"Discovered Tests:     {discovered}")
    print(f"Tests Run:            {tests_run}")
    print(f"Successful Tests:     {successful_tests}")
    print(f"Failed Tests:         {failures}")
    print(f"Errors:               {errors}")
    print(f"Skipped Tests:        {skipped}")
    print(f"Expected Failures:    {expected_failures}")
    print(f"Unexpected Successes: {unexpected_successes}")
    if cov_summary is not None:
        print(f"Statement Coverage:   {cov_summary['statement_percent']:.2f}%")
        print(f"Branch Coverage:      {cov_summary['branch_percent']:.2f}%")
        print(f"Combined Coverage:    {cov_summary['combined_percent']:.2f}%")
        if min_coverage is not None:
            print(f"Coverage Threshold:   {min_coverage:.2f}% ({coverage_metric})")
    print(f"Overall Result:       {'SUCCESS' if is_successful else 'FAILED'}")
    print("=" * 60)

    # Strict fail-closed assertions
    if discovered <= 0:
        print(f"::error::Test suite discovery failed: 0 tests found in {tests_dir}", file=sys.stderr)
        return 1

    if tests_run != discovered:
        print(f"::error::Test count mismatch: tests run ({tests_run}) != discovered ({discovered})", file=sys.stderr)
        return 1

    if failures > 0 or errors > 0:
        print(f"::error::Test suite failed with {failures} failures and {errors} errors", file=sys.stderr)
        return 1

    if skipped > 0:
        print(f"::error::Test suite contains {skipped} unexpected skipped tests. All tests must be active.", file=sys.stderr)
        return 1

    if expected_failures > 0:
        print(f"::error::Test suite contains {expected_failures} unapproved expected failures.", file=sys.stderr)
        return 1

    if unexpected_successes > 0:
        print(f"::error::Test suite reported {unexpected_successes} unexpected successes.", file=sys.stderr)
        return 1

    if successful_tests != tests_run:
        print(f"::error::Successful tests ({successful_tests}) != tests run ({tests_run})", file=sys.stderr)
        return 1

    if not cov_ok:
        for err in cov_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(f"All {successful_tests} unit tests passed successfully on Python {python_version} with 0 skips and 0 errors.")
    return 0


def main():
    parser = argparse.ArgumentParser(description="InfraFlow CI Python Precision Test Runner")
    parser.add_argument("pos_tests_dir", nargs="?", default=None, help="Path to tests directory (positional)")
    parser.add_argument("pos_reports_dir", nargs="?", default=None, help="Path to reports directory (positional)")
    parser.add_argument("pos_python_version", nargs="?", default=None, help="Target Python version label (positional)")
    parser.add_argument("--tests-dir", default=None, help="Path to tests directory")
    parser.add_argument("--reports-dir", default=None, help="Path to reports directory")
    parser.add_argument("--python-version", default=None, help="Target Python version label")
    parser.add_argument("--coverage", action="store_true", help="Collect statement + branch coverage and emit reports")
    parser.add_argument("--min-coverage", type=float, default=None, help="Fail closed if measured coverage is below threshold")
    parser.add_argument(
        "--coverage-metric",
        choices=["combined", "statement"],
        default=DEFAULT_COVERAGE_METRIC,
        help="Coverage metric enforced against --min-coverage (default: combined)",
    )
    parser.add_argument("--coverage-rcfile", default=None, help="Explicit path to coverage config (default: pyproject.toml)")
    parser.add_argument("--step-summary", default=None, help="Path to append Markdown coverage summary")
    parser.add_argument(
        "--verify-coverage-json",
        default=None,
        help="Validate an existing coverage.json against --min-coverage without running tests",
    )
    args = parser.parse_args()

    if args.verify_coverage_json is not None:
        ok, cov_summary, errs = evaluate_coverage_gate(
            args.verify_coverage_json,
            min_coverage=args.min_coverage,
            metric=args.coverage_metric,
        )
        if cov_summary:
            print(json.dumps(cov_summary, indent=2))
        if not ok:
            for err in errs:
                print(f"::error::{err}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    tests_dir = args.tests_dir or args.pos_tests_dir or "tests"
    reports_dir = args.reports_dir or args.pos_reports_dir or "reports"
    python_version = args.python_version or args.pos_python_version or f"{sys.version_info.major}.{sys.version_info.minor}"

    exit_code = run_suite(
        tests_dir,
        reports_dir,
        python_version,
        enable_coverage=args.coverage or (args.min_coverage is not None),
        min_coverage=args.min_coverage,
        coverage_metric=args.coverage_metric,
        coverage_rcfile=args.coverage_rcfile,
        step_summary_file=args.step_summary,
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
