#!/usr/bin/env python3
"""
InfraFlow CI Python Test Discovery and Precision Accounting Runner

Discovers and executes unittest suites with exact accounting of discovered,
run, passed, failed, error, skipped, expected failure, and unexpected success counts.
Guarantees agreement between structured JSON report and process exit code.
"""

import os
import sys
import json
import argparse
import unittest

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

def run_suite(tests_dir: str, reports_dir: str, python_version: str):
    os.makedirs(reports_dir, exist_ok=True)
    log_file = os.path.join(reports_dir, f"python-test-py{python_version}.log")
    json_file = os.path.join(reports_dir, f"python-test-report-py{python_version}.json")

    loader = unittest.TestLoader()
    suite = loader.discover(tests_dir, top_level_dir=tests_dir, pattern="test_*.py")
    discovered = suite.countTestCases()

    with open(log_file, "w", encoding="utf-8") as f_log:
        runner = PrecisionTestRunner(stream=f_log, verbosity=2)
        result = runner.run(suite)

    tests_run = result.testsRun
    successful_tests = len(result.successes)
    failures = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)
    expected_failures = len(result.expectedFailures)
    unexpected_successes = len(result.unexpectedSuccesses)

    # Acceptance condition: strictly all discovered tests run, zero failures/errors/skips/xfails/xpasses
    is_successful = (
        discovered > 0
        and tests_run == discovered
        and failures == 0
        and errors == 0
        and skipped == 0
        and expected_failures == 0
        and unexpected_successes == 0
        and successful_tests == tests_run
    )

    summary = {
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
    args = parser.parse_args()

    tests_dir = args.tests_dir or args.pos_tests_dir or "tests"
    reports_dir = args.reports_dir or args.pos_reports_dir or "reports"
    python_version = args.python_version or args.pos_python_version or f"{sys.version_info.major}.{sys.version_info.minor}"

    exit_code = run_suite(tests_dir, reports_dir, python_version)
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
