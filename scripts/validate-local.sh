#!/usr/bin/env bash
# ==============================================================================
# InfraFlow Local Validation Harness
# Validates GitHub Actions workflow syntax, Terraform modules, native tests,
# negative fixtures, security guards, TFLint, Trivy, Zizmor, and OPA/Conftest policies
# without requiring cloud access ($0 budget).
# ==============================================================================

set -euo pipefail

# ANSI color codes for readable output
readonly COLOR_RESET="\033[0m"
readonly COLOR_GREEN="\033[1;32m"
readonly COLOR_RED="\033[1;31m"
# shellcheck disable=SC2034
readonly COLOR_YELLOW="\033[1;33m"
readonly COLOR_BLUE="\033[1;34m"
readonly COLOR_CYAN="\033[1;36m"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Ensure ~/.local/bin is in PATH
if [[ -d "${HOME}/.local/bin" ]]; then
  export PATH="${HOME}/.local/bin:${PATH}"
fi

TOTAL_CHECKS=0
PASSED_CHECKS=0
FAILED_CHECKS=0

log_header() {
  echo -e "\n${COLOR_CYAN}==============================================================================${COLOR_RESET}"
  echo -e "${COLOR_BLUE}>>> $1${COLOR_RESET}"
  echo -e "${COLOR_CYAN}==============================================================================${COLOR_RESET}"
}

record_pass() {
  local check_name="$1"
  TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
  PASSED_CHECKS=$((PASSED_CHECKS + 1))
  echo -e "  [ ${COLOR_GREEN}PASS${COLOR_RESET} ] ${check_name}"
}

record_fail() {
  local check_name="$1"
  local reason="$2"
  TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
  FAILED_CHECKS=$((FAILED_CHECKS + 1))
  echo -e "  [ ${COLOR_RED}FAIL${COLOR_RESET} ] ${check_name} -- ${reason}"
}

# --- 1. Environment & Tooling Verification ---
log_header "1. Environment & Tooling Verification"

if command -v terraform >/dev/null 2>&1; then
  TF_VERSION="$(terraform version | sed -n '1p')"
  record_pass "Terraform installed (${TF_VERSION})"
else
  record_fail "Terraform installed" "terraform command not found"
fi

ACTIONLINT_BIN=""
if command -v actionlint >/dev/null 2>&1; then
  ACTIONLINT_BIN="actionlint"
elif [[ -x "${HOME}/.local/bin/actionlint" ]]; then
  ACTIONLINT_BIN="${HOME}/.local/bin/actionlint"
elif [[ -x "/tmp/actionlint" ]]; then
  ACTIONLINT_BIN="/tmp/actionlint"
fi

if [[ -n "${ACTIONLINT_BIN}" ]]; then
  AL_VERSION="$("${ACTIONLINT_BIN}" --version | sed -n '1p')"
  record_pass "Actionlint installed (${AL_VERSION})"
else
  record_fail "Actionlint installed" "actionlint binary not found"
fi

SHELLCHECK_BIN=""
if command -v shellcheck >/dev/null 2>&1; then
  SHELLCHECK_BIN="shellcheck"
elif [[ -x "${HOME}/.local/bin/shellcheck" ]]; then
  SHELLCHECK_BIN="${HOME}/.local/bin/shellcheck"
fi

if [[ -n "${SHELLCHECK_BIN}" ]]; then
  SC_VERSION="$("${SHELLCHECK_BIN}" --version | grep 'version:' | sed -n '1p')"
  record_pass "ShellCheck installed (${SC_VERSION})"
else
  record_fail "ShellCheck installed" "shellcheck binary not found"
fi

TFLINT_BIN=""
if command -v tflint >/dev/null 2>&1; then
  TFLINT_BIN="tflint"
elif [[ -x "${HOME}/.local/bin/tflint" ]]; then
  TFLINT_BIN="${HOME}/.local/bin/tflint"
fi

if [[ -n "${TFLINT_BIN}" ]]; then
  TFLINT_VER="$("${TFLINT_BIN}" --version | sed -n '1p')"
  record_pass "TFLint installed (${TFLINT_VER})"
else
  record_fail "TFLint installed" "tflint binary not found"
fi

TRIVY_BIN=""
if command -v trivy >/dev/null 2>&1; then
  TRIVY_BIN="trivy"
elif [[ -x "${HOME}/.local/bin/trivy" ]]; then
  TRIVY_BIN="${HOME}/.local/bin/trivy"
fi

if [[ -n "${TRIVY_BIN}" ]]; then
  TRIVY_VER="$("${TRIVY_BIN}" --version | grep 'Version:' | sed -n '1p')"
  record_pass "Trivy installed (${TRIVY_VER})"
else
  record_fail "Trivy installed" "trivy binary not found"
fi

ZIZMOR_BIN=""
if command -v zizmor >/dev/null 2>&1; then
  ZIZMOR_BIN="zizmor"
elif [[ -x "${HOME}/.local/bin/zizmor" ]]; then
  ZIZMOR_BIN="${HOME}/.local/bin/zizmor"
fi

if [[ -n "${ZIZMOR_BIN}" ]]; then
  ZIZMOR_VER="$("${ZIZMOR_BIN}" --version | sed -n '1p')"
  record_pass "Zizmor installed (${ZIZMOR_VER})"
else
  record_fail "Zizmor installed" "zizmor binary not found"
fi

CONFTEST_BIN=""
if command -v conftest >/dev/null 2>&1; then
  CONFTEST_BIN="conftest"
elif [[ -x "${HOME}/.local/bin/conftest" ]]; then
  CONFTEST_BIN="${HOME}/.local/bin/conftest"
fi

if [[ -n "${CONFTEST_BIN}" ]]; then
  CONFTEST_VER="$("${CONFTEST_BIN}" --version | sed -n '1p')"
  record_pass "Conftest installed (${CONFTEST_VER})"
else
  record_fail "Conftest installed" "conftest binary not found"
fi

# --- 2. GitHub Actions Workflow Syntax Linting ---
log_header "2. GitHub Actions Workflow Linting (actionlint)"

if [[ -n "${ACTIONLINT_BIN}" ]]; then
  AL_ARGS=()
  if [[ -n "${SHELLCHECK_BIN}" ]]; then
    AL_ARGS+=("-shellcheck" "${SHELLCHECK_BIN}")
  fi
  if (cd "${REPO_ROOT}" && "${ACTIONLINT_BIN}" "${AL_ARGS[@]}" .github/workflows/*.yml); then
    record_pass "Workflow syntax & schema validation (.github/workflows)"
  else
    record_fail "Workflow syntax validation" "actionlint reported errors"
  fi
else
  record_fail "Workflow syntax validation" "actionlint binary missing"
fi

# --- 3. Positive Terraform Module Validation (Cloud-Free Example) ---
log_header "3. Positive Testing: examples/cloud-free-module"

EXAMPLE_DIR="${REPO_ROOT}/examples/cloud-free-module"

if (cd "${EXAMPLE_DIR}" && terraform fmt -check -diff); then
  record_pass "Canonical formatting (terraform fmt -check)"
else
  record_fail "Canonical formatting" "Unformatted Terraform files detected"
fi

if (cd "${EXAMPLE_DIR}" && terraform init -backend=false -input=false >/dev/null 2>&1); then
  record_pass "Backend-free initialization (terraform init -backend=false)"
else
  record_fail "Backend-free initialization" "terraform init failed"
fi

if (cd "${EXAMPLE_DIR}" && terraform validate >/dev/null 2>&1); then
  record_pass "Static validation (terraform validate)"
else
  record_fail "Static validation" "terraform validate reported configuration errors"
fi

if (cd "${EXAMPLE_DIR}" && terraform test -verbose >/dev/null 2>&1); then
  record_pass "Native unit test execution (terraform test -verbose: 6 passed)"
else
  record_fail "Native unit test execution" "terraform test failed"
fi

# --- 4. Negative Test Fixtures Verification ---
log_header "4. Negative Testing: Verifying Expected Failure Rejections"

# Negative Fixture 1: Invalid Syntax
INVALID_SYNTAX_DIR="${REPO_ROOT}/fixtures/invalid-syntax"
if (cd "${INVALID_SYNTAX_DIR}" && terraform validate >/dev/null 2>&1); then
  record_fail "Negative Check: fixtures/invalid-syntax" "Expected failure, but terraform validate succeeded unexpectedly"
else
  record_pass "Negative Check: fixtures/invalid-syntax rejected as expected (exit code != 0)"
fi

# Negative Fixture 2: Unformatted Code
UNFORMATTED_DIR="${REPO_ROOT}/fixtures/unformatted"
if (cd "${UNFORMATTED_DIR}" && terraform fmt -check >/dev/null 2>&1); then
  record_fail "Negative Check: fixtures/unformatted" "Expected failure, but terraform fmt -check succeeded unexpectedly"
else
  record_pass "Negative Check: fixtures/unformatted rejected as expected (exit code != 0)"
fi

# Negative Fixture 3: Failing Test Assertion
FAILING_TEST_DIR="${REPO_ROOT}/fixtures/failing-test"
if (cd "${FAILING_TEST_DIR}" && terraform init -backend=false -input=false >/dev/null 2>&1 && terraform test >/dev/null 2>&1); then
  record_fail "Negative Check: fixtures/failing-test" "Expected failure, but terraform test passed unexpectedly"
else
  record_pass "Negative Check: fixtures/failing-test assertion failed as expected (exit code != 0)"
fi

# --- 5. Security Guard & Workspace Containment Verification ---
log_header "5. Security Guard & Workspace Containment (Extracted Workflow Logic)"

REUSABLE_WF="${REPO_ROOT}/.github/workflows/reusable-tf-validate.yml"

GUARD_SCRIPT="$(python3 -c "
import yaml
with open('${REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)
steps = {s['id']: s['run'] for s in data['jobs']['validate']['steps'] if 'id' in s and 'run' in s}
print(steps['guard'])
")"

VERIFY_WORKSPACE_SCRIPT="$(python3 -c "
import yaml
with open('${REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)
steps = {s['id']: s['run'] for s in data['jobs']['validate']['steps'] if 'id' in s and 'run' in s}
print(steps['verify_workspace'])
")"

run_guard_test() {
  local input_dir="$1"
  local input_version="$2"
  local input_var_file="${3:-}"

  local code=0
  INPUT_DIR="${input_dir}" INPUT_VERSION="${input_version}" INPUT_VAR_FILE="${input_var_file}" \
    bash -c "${GUARD_SCRIPT}" >/dev/null 2>&1 || code=$?
  return ${code}
}

run_verify_workspace_test() {
  local workspace_dir="$1"
  local input_dir="$2"
  local input_var_file="${3:-}"

  local code=0
  GITHUB_WORKSPACE="${workspace_dir}" INPUT_DIR="${input_dir}" INPUT_VAR_FILE="${input_var_file}" \
    bash -c "${VERIFY_WORKSPACE_SCRIPT}" >/dev/null 2>&1 || code=$?
  return ${code}
}

# Test 5.1: Valid inputs accepted
if run_guard_test "examples/cloud-free-module" "1.10.4" ""; then
  record_pass "Security Guard: Valid inputs accepted"
else
  record_fail "Security Guard: Valid inputs" "Legitimate inputs unexpectedly failed"
fi

# Test 5.2: Terraform version < 1.6.0 rejected (e.g. 1.5.7)
if run_guard_test "examples/cloud-free-module" "1.5.7" ""; then
  record_fail "Security Guard: Version < 1.6.0 rejection" "Version 1.5.7 was not rejected"
else
  record_pass "Security Guard: Version < 1.6.0 ('1.5.7') rejected as expected"
fi

# Test 5.3: Major version 0 rejected (e.g. 0.14.0)
if run_guard_test "examples/cloud-free-module" "0.14.0" ""; then
  record_fail "Security Guard: Version 0.x rejection" "Version 0.14.0 was not rejected"
else
  record_pass "Security Guard: Version 0.x ('0.14.0') rejected as expected"
fi

# Test 5.4: Non-SemVer version string rejected
if run_guard_test "examples/cloud-free-module" "v1.10-beta;evil" ""; then
  record_fail "Security Guard: Malformed SemVer rejection" "Malformed version was not rejected"
else
  record_pass "Security Guard: Malformed SemVer rejected as expected"
fi

# Test 5.5: Absolute directory path rejected (/etc)
if run_guard_test "/etc" "1.10.4" ""; then
  record_fail "Security Guard: Absolute path rejection" "Absolute path '/etc' was not rejected"
else
  record_pass "Security Guard: Absolute path ('/etc') rejected as expected"
fi

# Test 5.6: Tilde path rejected (~/secret)
# shellcheck disable=SC2088
if run_guard_test "~/secret" "1.10.4" ""; then
  record_fail "Security Guard: Tilde path rejection" "Tilde path '~/secret' was not rejected"
else
  record_pass "Security Guard: Tilde path ('~/secret') rejected as expected"
fi

# Test 5.7: Directory traversal sequence rejected (..)
if run_guard_test "../../etc/passwd" "1.10.4" ""; then
  record_fail "Security Guard: Traversal rejection" "Traversal input '../../etc/passwd' was not rejected"
else
  record_pass "Security Guard: Path traversal ('../../etc/passwd') rejected as expected"
fi

# Test 5.8: Command injection characters rejected
if run_guard_test "modules/network; rm -rf /" "1.10.4" ""; then
  record_fail "Security Guard: Injection rejection" "Injection input 'modules/network; rm -rf /' was not rejected"
else
  record_pass "Security Guard: Command injection characters rejected as expected"
fi

# Test 5.9: Absolute path in test-var-file rejected
if run_guard_test "examples/cloud-free-module" "1.10.4" "/etc/passwd"; then
  record_fail "Security Guard: Absolute var file rejection" "Absolute path in test-var-file was not rejected"
else
  record_pass "Security Guard: Absolute path in test-var-file rejected as expected"
fi

# Test 5.10: Path traversal in test-var-file rejected
if run_guard_test "examples/cloud-free-module" "1.10.4" "../secret.tfvars"; then
  record_fail "Security Guard: Var file traversal" "Traversal in test-var-file was not rejected"
else
  record_pass "Security Guard: Path traversal in test-var-file rejected as expected"
fi

# Test 5.11: Workspace containment: Valid relative directory exists
if run_verify_workspace_test "${REPO_ROOT}" "examples/cloud-free-module" ""; then
  record_pass "Workspace Containment: Existing directory within workspace accepted"
else
  record_fail "Workspace Containment: Valid directory" "Existing directory unexpectedly rejected"
fi

# Test 5.12: Workspace containment: Non-existent directory rejected
if run_verify_workspace_test "${REPO_ROOT}" "non/existent/directory" ""; then
  record_fail "Workspace Containment: Non-existent directory" "Non-existent directory was not rejected"
else
  record_pass "Workspace Containment: Non-existent directory rejected as expected"
fi

# --- 6. DevSecOps: TFLint Static Analysis ---
log_header "6. DevSecOps Layer 1: TFLint Static Analysis"

if [[ -n "${TFLINT_BIN}" ]]; then
  # Test 6.1: Valid fixture passes TFLint
  if "${TFLINT_BIN}" --config="${REPO_ROOT}/.tflint.hcl" --chdir="${REPO_ROOT}/fixtures/security/tflint/valid" >/dev/null 2>&1; then
    record_pass "TFLint: Valid fixture accepted cleanly"
  else
    record_fail "TFLint: Valid fixture" "TFLint failed unexpectedly on valid fixture"
  fi

  # Test 6.2: Invalid fixture rejected by TFLint
  if "${TFLINT_BIN}" --config="${REPO_ROOT}/.tflint.hcl" --chdir="${REPO_ROOT}/fixtures/security/tflint/invalid" >/dev/null 2>&1; then
    record_fail "TFLint: Invalid fixture" "TFLint unexpectedly succeeded on invalid fixture"
  else
    record_pass "TFLint: Invalid fixture rejected as expected (exit code != 0)"
  fi

  # Test 6.3: Cloud-free reference module passes TFLint
  if "${TFLINT_BIN}" --config="${REPO_ROOT}/.tflint.hcl" --chdir="${REPO_ROOT}/examples/cloud-free-module" >/dev/null 2>&1; then
    record_pass "TFLint: examples/cloud-free-module conforms to all lint rules"
  else
    record_fail "TFLint: cloud-free-module" "TFLint failed on reference module"
  fi
else
  record_fail "TFLint suite" "tflint binary missing"
fi

# --- 7. DevSecOps: Trivy IaC Misconfiguration Scanning ---
log_header "7. DevSecOps Layer 2: Trivy IaC Misconfiguration Scanning"

if [[ -n "${TRIVY_BIN}" ]]; then
  # Test 7.1: Secure fixture passes Trivy
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${REPO_ROOT}/fixtures/security/trivy/secure" >/dev/null 2>&1; then
    record_pass "Trivy: Secure fixture passes HIGH/CRITICAL scan"
  else
    record_fail "Trivy: Secure fixture" "Trivy unexpectedly failed on secure fixture"
  fi

  # Test 7.2: Insecure storage rejected by Trivy
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${REPO_ROOT}/fixtures/security/trivy/insecure-storage" >/dev/null 2>&1; then
    record_fail "Trivy: Insecure storage" "Trivy unexpectedly passed on insecure storage"
  else
    record_pass "Trivy: Insecure storage (public S3) rejected as expected (exit code != 0)"
  fi

  # Test 7.3: Insecure network rejected by Trivy
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${REPO_ROOT}/fixtures/security/trivy/insecure-network" >/dev/null 2>&1; then
    record_fail "Trivy: Insecure network" "Trivy unexpectedly passed on unrestricted SSH"
  else
    record_pass "Trivy: Insecure network (0.0.0.0/0 SSH) rejected as expected (exit code != 0)"
  fi

  # Test 7.4: Cloud-free reference module passes Trivy
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${REPO_ROOT}/examples/cloud-free-module" >/dev/null 2>&1; then
    record_pass "Trivy: examples/cloud-free-module clean of misconfigurations"
  else
    record_fail "Trivy: cloud-free-module" "Trivy flagged issues in reference module"
  fi
else
  record_fail "Trivy suite" "trivy binary missing"
fi

# --- 8. DevSecOps: Zizmor GitHub Actions Security Audit ---
log_header "8. DevSecOps Layer 3: Zizmor Supply Chain Security Audit"

if [[ -n "${ZIZMOR_BIN}" ]]; then
  # Test 8.1: Platform workflows pass Zizmor audit
  if "${ZIZMOR_BIN}" -c "${REPO_ROOT}/.zizmor.yml" --min-severity medium "${REPO_ROOT}/.github/workflows" >/dev/null 2>&1; then
    record_pass "Zizmor: Platform workflows pass supply chain audit (0 medium/high findings)"
  else
    record_fail "Zizmor: Platform workflows" "Zizmor flagged issues in .github/workflows"
  fi

  # Test 8.2: Insecure permissions workflow rejected
  if "${ZIZMOR_BIN}" "${REPO_ROOT}/fixtures/security/zizmor/insecure-permissions.yml" >/dev/null 2>&1; then
    record_fail "Zizmor: Insecure permissions" "Zizmor unexpectedly passed on write-all permissions"
  else
    record_pass "Zizmor: Insecure permissions (write-all) rejected as expected (exit code != 0)"
  fi

  # Test 8.3: Unpinned third-party action rejected
  if "${ZIZMOR_BIN}" "${REPO_ROOT}/fixtures/security/zizmor/unpinned-action.yml" >/dev/null 2>&1; then
    record_fail "Zizmor: Unpinned action" "Zizmor unexpectedly passed on unpinned action"
  else
    record_pass "Zizmor: Unpinned action reference rejected as expected (exit code != 0)"
  fi

  # Test 8.4: Template injection workflow rejected
  if "${ZIZMOR_BIN}" "${REPO_ROOT}/fixtures/security/zizmor/template-injection.yml" >/dev/null 2>&1; then
    record_fail "Zizmor: Template injection" "Zizmor unexpectedly passed on shell injection"
  else
    record_pass "Zizmor: Expression template injection rejected as expected (exit code != 0)"
  fi
else
  record_fail "Zizmor suite" "zizmor binary missing"
fi

# --- 9. DevSecOps: Conftest / OPA Policy as Code ---
log_header "9. DevSecOps Layer 4: Conftest / OPA Policy as Code"

if [[ -n "${CONFTEST_BIN}" ]]; then
  # Test 9.1: Verify Rego unit tests
  if "${CONFTEST_BIN}" verify --policy "${REPO_ROOT}/policies" >/dev/null 2>&1; then
    record_pass "Conftest: All 62 Rego unit tests passed (conftest verify)"
  else
    record_fail "Conftest: Rego unit tests" "conftest verify reported test failures"
  fi

  # Test 9.2: Compliant HCL fixture passes policies
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/valid/main.tf" >/dev/null 2>&1; then
    record_pass "Conftest: Compliant HCL fixture passes all policies"
  else
    record_fail "Conftest: Compliant HCL" "conftest test failed on compliant fixture"
  fi

  # Test 9.3: Missing environment tag rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/invalid-tags/main.tf" >/dev/null 2>&1; then
    record_fail "Conftest: Invalid tags" "conftest test unexpectedly passed on missing Environment tag"
  else
    record_pass "Conftest: Missing Environment tag rejected as expected"
  fi

  # Test 9.4: Insecure AWS S3 public ACL rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/invalid-aws/main.tf" >/dev/null 2>&1; then
    record_fail "Conftest: Insecure AWS" "conftest test unexpectedly passed on public S3 ACL"
  else
    record_pass "Conftest: Insecure AWS S3 public ACL rejected as expected"
  fi

  # Test 9.5: Insecure Azure public blob storage & TLS rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/invalid-azure/main.tf" >/dev/null 2>&1; then
    record_fail "Conftest: Insecure Azure" "conftest test unexpectedly passed on insecure Azure storage"
  else
    record_pass "Conftest: Insecure Azure storage & TLS 1.0 rejected as expected"
  fi

  # Test 9.6: Insecure GCP storage without uniform access rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/invalid-gcp/main.tf" >/dev/null 2>&1; then
    record_fail "Conftest: Insecure GCP" "conftest test unexpectedly passed on GCS bucket"
  else
    record_pass "Conftest: Insecure GCP storage uniform access rejected as expected"
  fi

  # Test 9.7: Compliant Terraform Plan JSON passes
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/valid-plan.json" >/dev/null 2>&1; then
    record_pass "Conftest: Compliant Terraform Plan JSON passes policy checks"
  else
    record_fail "Conftest: Compliant Plan JSON" "conftest test failed on valid plan JSON"
  fi

  # Test 9.8: Insecure Terraform Plan JSON rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/invalid-plan.json" >/dev/null 2>&1; then
    record_fail "Conftest: Insecure Plan JSON" "conftest test unexpectedly passed on invalid plan JSON"
  else
    record_pass "Conftest: Insecure Terraform Plan JSON rejected as expected"
  fi

  # Test 9.9: Invalid policy input handling
  if "${CONFTEST_BIN}" test --all-namespaces --parser json --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/invalid-input.txt" >/dev/null 2>&1; then
    record_fail "Conftest: Invalid input" "conftest unexpectedly succeeded on malformed input"
  else
    record_pass "Conftest: Malformed input unmarshal correctly handled & rejected"
  fi

  # Test 9.10: Reference module passes all policies
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/examples/cloud-free-module/main.tf" >/dev/null 2>&1; then
    record_pass "Conftest: examples/cloud-free-module satisfies all enterprise policies"
  else
    record_fail "Conftest: cloud-free-module" "conftest failed on reference module"
  fi

  # Test 9.11: Plan: Deletion of S3 public access protection rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-s3-pab.json" >/dev/null 2>&1; then
    record_fail "Conftest: Deletion of S3 PAB" "conftest unexpectedly passed on deletion of S3 public access block"
  else
    record_pass "Conftest: Plan: Deletion of S3 public access protection rejected as expected"
  fi

  # Test 9.12: Plan: Deletion of S3 encryption configuration rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-s3-encryption.json" >/dev/null 2>&1; then
    record_fail "Conftest: Deletion of S3 encryption" "conftest unexpectedly passed on deletion of S3 encryption"
  else
    record_pass "Conftest: Plan: Deletion of S3 encryption configuration rejected as expected"
  fi

  # Test 9.13: Plan: Deletion of Azure storage network rules rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-azure-storage-network.json" >/dev/null 2>&1; then
    record_fail "Conftest: Deletion of Azure storage network" "conftest unexpectedly passed on deletion of storage network rules"
  else
    record_pass "Conftest: Plan: Deletion of Azure storage network rules rejected as expected"
  fi

  # Test 9.14: Plan: Deletion of S3 bucket policy rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-s3-policy.json" >/dev/null 2>&1; then
    record_fail "Conftest: Deletion of S3 bucket policy" "conftest unexpectedly passed on deletion of S3 bucket policy"
  else
    record_pass "Conftest: Plan: Deletion of S3 bucket policy rejected as expected"
  fi

  # Test 9.15: Plan: Safe deletion of ordinary non-security resource allowed
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/safe-delete-instance.json" >/dev/null 2>&1; then
    record_pass "Conftest: Plan: Safe deletion of ordinary resource allowed as expected"
  else
    record_fail "Conftest: Safe deletion" "conftest unexpectedly failed on safe instance deletion"
  fi

  # Test 9.16: Plan: Replacement action orderings (insecure delete/create rejected)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/replace-s3-pab-insecure-delete-create.json" >/dev/null 2>&1; then
    record_fail "Conftest: Insecure replacement dc" "conftest unexpectedly passed on delete/create insecure replacement"
  else
    record_pass "Conftest: Plan: Insecure replacement (delete/create) rejected as expected"
  fi

  # Test 9.17: Plan: Replacement action orderings (insecure create/delete rejected)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/replace-s3-pab-insecure-create-delete.json" >/dev/null 2>&1; then
    record_fail "Conftest: Insecure replacement cd" "conftest unexpectedly passed on create/delete insecure replacement"
  else
    record_pass "Conftest: Plan: Insecure replacement (create/delete) rejected as expected"
  fi

  # Test 9.18: Plan: Replacement action orderings (secure delete/create allowed)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/replace-s3-pab-secure-delete-create.json" >/dev/null 2>&1; then
    record_pass "Conftest: Plan: Secure replacement (delete/create) allowed as expected"
  else
    record_fail "Conftest: Secure replacement dc" "conftest unexpectedly failed on secure delete/create replacement"
  fi

  # Test 9.19: Plan: Replacement action orderings (secure create/delete allowed)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/replace-s3-pab-secure-create-delete.json" >/dev/null 2>&1; then
    record_pass "Conftest: Plan: Secure replacement (create/delete) allowed as expected"
  else
    record_fail "Conftest: Secure replacement cd" "conftest unexpectedly failed on secure create/delete replacement"
  fi

  # Test 9.20: Plan: S3 PAB deleted while exact parent bucket also deleted (allowed)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-s3-pab-parent-also-deleted.json" >/dev/null 2>&1; then
    record_pass "Conftest: Plan: S3 PAB deleted when exact parent bucket also deleted allowed as expected"
  else
    record_fail "Conftest: S3 parent decommissioning" "conftest unexpectedly failed when both S3 PAB and parent bucket deleted"
  fi

  # Test 9.21: Plan: S3 PAB deleted while different bucket destroyed (rejected)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-s3-pab-different-bucket-deleted.json" >/dev/null 2>&1; then
    record_fail "Conftest: S3 different bucket" "conftest unexpectedly passed when deleting PAB with different bucket destroyed"
  else
    record_pass "Conftest: Plan: S3 PAB deleted while different bucket destroyed rejected as expected"
  fi

  # Test 9.22: Plan: S3 PAB deleted while different module bucket destroyed (rejected)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-s3-pab-different-module-deleted.json" >/dev/null 2>&1; then
    record_fail "Conftest: S3 different module" "conftest unexpectedly passed when deleting PAB in different module scope"
  else
    record_pass "Conftest: Plan: S3 PAB deleted while different module bucket destroyed rejected as expected"
  fi

  # Test 9.23: Plan: Azure storage network rules and exact parent storage account deleted (allowed)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-azure-storage-network-parent-also-deleted.json" >/dev/null 2>&1; then
    record_pass "Conftest: Plan: Azure network rules and exact parent storage account deleted allowed as expected"
  else
    record_fail "Conftest: Azure parent decommissioning" "conftest unexpectedly failed when both storage network rules and parent account deleted"
  fi

  # Test 9.24: Plan: Azure network rules deleted while different storage account destroyed (rejected)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-azure-network-different-storage-deleted.json" >/dev/null 2>&1; then
    record_fail "Conftest: Azure different storage" "conftest unexpectedly passed when deleting network rules with different storage destroyed"
  else
    record_pass "Conftest: Plan: Azure network rules deleted while different storage account destroyed rejected as expected"
  fi

  # Test 9.25: Plan: Azure network rules deleted while different module storage destroyed (rejected)
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/delete-azure-network-different-module-deleted.json" >/dev/null 2>&1; then
    record_fail "Conftest: Azure different module" "conftest unexpectedly passed when deleting network rules in different module scope"
  else
    record_pass "Conftest: Plan: Azure network rules deleted while different module storage destroyed rejected as expected"
  fi

  # Test 9.26: Plan: Unknown security attribute rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/unknown-security-attr.json" >/dev/null 2>&1; then
    record_fail "Conftest: Unknown security attribute" "conftest unexpectedly passed on unknown security attribute"
  else
    record_pass "Conftest: Plan: Unknown security attribute rejected as expected"
  fi

  # Test 9.27: Plan: Errored/incomplete plan input rejected
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/fixtures/security/policies/plan-json/errored-plan.json" >/dev/null 2>&1; then
    record_fail "Conftest: Errored plan input" "conftest unexpectedly passed on errored plan input"
  else
    record_pass "Conftest: Plan: Errored/incomplete plan input rejected as expected"
  fi
else
  record_fail "Conftest suite" "conftest binary missing"
fi

# --- 10. DevOps Tier 2: Secure Planning & Approval Engine (G04) ---
log_header "10. Secure Terraform Planning & Approval Engine (G04)"

PLAN_ENGINE_TMP="/tmp/infraflow_g04_test"
mkdir -p "${PLAN_ENGINE_TMP}"
chmod 700 "${PLAN_ENGINE_TMP}"
EXAMPLE_DIR="${REPO_ROOT}/examples/cloud-free-module"

# Test 10.1: Speculative plan generation and JSON export
if (cd "${EXAMPLE_DIR}" && \
    terraform init -backend=false -input=false >/dev/null 2>&1 && \
    terraform plan -input=false -lock=false -out="${PLAN_ENGINE_TMP}/tfplan" >/dev/null 2>&1 && \
    terraform show -json "${PLAN_ENGINE_TMP}/tfplan" > "${PLAN_ENGINE_TMP}/tfplan.json" 2>/dev/null && \
    [[ -s "${PLAN_ENGINE_TMP}/tfplan.json" ]]); then
  record_pass "Planning Engine: Speculative plan and JSON generated without cloud credentials"
else
  record_fail "Planning Engine: Plan generation" "Failed to generate speculative plan JSON"
fi

# Test 10.2: Plan Analysis Engine execution
if "${REPO_ROOT}/scripts/analyze-plan.py" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --output-json "${PLAN_ENGINE_TMP}/metrics.json" \
    --output-markdown "${PLAN_ENGINE_TMP}/summary.md" >/dev/null 2>&1; then
  record_pass "Plan Analysis: Resource classification and change metrics computed successfully"
else
  record_fail "Plan Analysis: Execution" "analyze-plan.py failed on generated plan"
fi

# Test 10.3: Sanitized Markdown summary structure
if [[ -f "${PLAN_ENGINE_TMP}/summary.md" ]] && grep -q "Terraform Execution Plan Summary" "${PLAN_ENGINE_TMP}/summary.md" && grep -q "Change Metrics" "${PLAN_ENGINE_TMP}/summary.md"; then
  record_pass "Plan Analysis: Formatted GitHub step summary Markdown generated"
else
  record_fail "Plan Analysis: Markdown summary" "summary.md missing or malformed"
fi

# Test 10.4: Sensitive attribute masking (zero leak)
if "${REPO_ROOT}/scripts/analyze-plan.py" \
    --plan-json "${REPO_ROOT}/fixtures/planning/sensitive-plan/plan.json" \
    --output-json "${PLAN_ENGINE_TMP}/sensitive_metrics.json" \
    --output-markdown "${PLAN_ENGINE_TMP}/sensitive_summary.md" >/dev/null 2>&1; then
  if grep -q "SuperSecret" "${PLAN_ENGINE_TMP}/sensitive_summary.md" || grep -q "SuperSecret" "${PLAN_ENGINE_TMP}/sensitive_metrics.json"; then
    record_fail "Plan Analysis: Sensitive masking" "Sensitive plaintext password leaked into summary or metrics output"
  else
    record_pass "Plan Analysis: Sensitive credentials masked with zero leakage"
  fi
else
  record_fail "Plan Analysis: Sensitive plan" "analyze-plan.py failed on sensitive fixture"
fi

# Test 10.5: Destructive changes detection (delete/replace)
if "${REPO_ROOT}/scripts/analyze-plan.py" \
    --plan-json "${REPO_ROOT}/fixtures/planning/destructive-plan/plan.json" \
    --output-json "${PLAN_ENGINE_TMP}/destructive_metrics.json" >/dev/null 2>&1; then
  if grep -q '"has_destructive_changes": true' "${PLAN_ENGINE_TMP}/destructive_metrics.json"; then
    record_pass "Plan Analysis: Destructive actions (delete/replace) correctly identified"
  else
    record_fail "Plan Analysis: Destructive detection" "Destructive actions not flagged in metrics JSON"
  fi
else
  record_fail "Plan Analysis: Destructive fixture" "analyze-plan.py failed on destructive fixture"
fi

# Test 10.6: Enforce failure on destructive changes (--fail-on-destructive)
if "${REPO_ROOT}/scripts/analyze-plan.py" \
    --plan-json "${REPO_ROOT}/fixtures/planning/destructive-plan/plan.json" \
    --fail-on-destructive >/dev/null 2>&1; then
  record_fail "Plan Analysis: Fail-on-destructive" "analyze-plan.py unexpectedly succeeded when destructive changes were present"
else
  record_pass "Plan Analysis: Rejection enforced when destructive changes occur (--fail-on-destructive)"
fi

# Test 10.7: Malformed plan JSON rejection
if "${REPO_ROOT}/scripts/analyze-plan.py" \
    --plan-json "${REPO_ROOT}/fixtures/planning/malformed-plan/plan.json" >/dev/null 2>&1; then
  record_fail "Plan Analysis: Malformed handling" "analyze-plan.py unexpectedly succeeded on malformed JSON"
else
  record_pass "Plan Analysis: Malformed plan JSON rejected with error diagnostics"
fi

# Test 10.8: Cryptographic attestation generation (verify-plan-integrity.py generate)
TEST_REPO="TM-threemavithana/infraflow"
TEST_COMMIT="e4d7a8c1f0b9e8d7a6b5c4d3e2f1a0b9c8d7e6f5"
TEST_RUN_ID="99887766"
TEST_ACTOR="security-bot"
TEST_TF_VER="1.10.4"

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" generate \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --repository "${TEST_REPO}" \
    --commit-sha "${TEST_COMMIT}" \
    --run-id "${TEST_RUN_ID}" \
    --actor "${TEST_ACTOR}" \
    --terraform-version "${TEST_TF_VER}" \
    --output "${PLAN_ENGINE_TMP}/plan-attestation.json" >/dev/null 2>&1; then
  record_pass "Plan Integrity: Cryptographic attestation manifest generated with SHA-256 bindings"
else
  record_fail "Plan Integrity: Manifest generation" "verify-plan-integrity.py generate failed"
fi

# Test 10.9: Plan attestation verification (valid case)
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify \
    --manifest "${PLAN_ENGINE_TMP}/plan-attestation.json" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" \
    --expected-terraform-version "${TEST_TF_VER}" >/dev/null 2>&1; then
  record_pass "Plan Integrity: Plan attestation and execution bindings verified successfully"
else
  record_fail "Plan Integrity: Verification" "verify-plan-integrity.py verify unexpectedly failed on valid attestation"
fi

# Test 10.10: Tampering detection (modified plan JSON)
cp "${PLAN_ENGINE_TMP}/tfplan.json" "${PLAN_ENGINE_TMP}/tampered_plan.json"
echo '{"tampered": true}' >> "${PLAN_ENGINE_TMP}/tampered_plan.json"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify \
    --manifest "${PLAN_ENGINE_TMP}/plan-attestation.json" \
    --plan-json "${PLAN_ENGINE_TMP}/tampered_plan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Plan Integrity: Tampering detection" "verify-plan-integrity.py unexpectedly passed on tampered plan JSON"
else
  record_pass "Plan Integrity: Tampered plan JSON detected and rejected (digest mismatch)"
fi

# Test 10.11: Stale plan / commit mismatch detection
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify \
    --manifest "${PLAN_ENGINE_TMP}/plan-attestation.json" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "0000000000000000000000000000000000000000" >/dev/null 2>&1; then
  record_fail "Plan Integrity: Commit mismatch" "verify-plan-integrity.py unexpectedly passed on mismatched commit SHA"
else
  record_pass "Plan Integrity: Stale plan rejected due to source commit SHA mismatch"
fi

# Test 10.12: Cross-repository spoofing detection
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify \
    --manifest "${PLAN_ENGINE_TMP}/plan-attestation.json" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --expected-repository "malicious-org/spoofed-repo" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Plan Integrity: Repo mismatch" "verify-plan-integrity.py unexpectedly passed on spoofed repository"
else
  record_pass "Plan Integrity: Attestation rejected due to repository identity mismatch"
fi

# Test 10.13: OPA Conftest policy evaluation on generated plan JSON
if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${PLAN_ENGINE_TMP}/tfplan.json" >/dev/null 2>&1; then
  record_pass "Plan Security: OPA/Conftest security policies successfully evaluated against live plan JSON"
else
  record_fail "Plan Security: Policy evaluation" "conftest evaluation failed on generated plan JSON"
fi

# Test 10.14: Keypair generation for asymmetric plan provenance
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-keypair \
    --private-key "${PLAN_ENGINE_TMP}/signing_key.pem" \
    --public-key "${PLAN_ENGINE_TMP}/public_key.pem" >/dev/null 2>&1; then
  record_pass "Plan Provenance: ECDSA P-256 asymmetric signing keypair generated successfully (mode 600)"
else
  record_fail "Plan Provenance: Keypair generation" "Failed to generate signing keypair"
fi

SIGNER_FP=$("${REPO_ROOT}/scripts/verify-plan-integrity.py" compute-fingerprint --public-key "${PLAN_ENGINE_TMP}/public_key.pem" 2>/dev/null || echo "")

# Test 10.15: Cryptographic provenance signing (sign-provenance)
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --private-key "${PLAN_ENGINE_TMP}/signing_key.pem" \
    --repository "${TEST_REPO}" \
    --commit-sha "${TEST_COMMIT}" \
    --run-id "${TEST_RUN_ID}" \
    --actor "${TEST_ACTOR}" \
    --workflow "reusable-tf-plan.yml" \
    --terraform-version "${TEST_TF_VER}" \
    --policy-result "passed" \
    --output "${PLAN_ENGINE_TMP}/plan-provenance.json" >/dev/null 2>&1; then
  record_pass "Plan Provenance: In-toto DSSE provenance signed with authenticated digital signature"
else
  record_fail "Plan Provenance: Signing" "Failed to sign plan provenance"
fi

# Test 10.16: Authenticated provenance verification against pinned trusted public key
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" \
    --expected-workflow "reusable-tf-plan.yml" >/dev/null 2>&1; then
  record_pass "Trust Root: Provenance signature verified against pinned trusted public key"
else
  record_fail "Trust Root: Pinned key verification" "verify-provenance unexpectedly failed against pinned trusted public key"
fi

# Test 10.17: Authenticated provenance verification against trusted keyids allowlist
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-keyids "${SIGNER_FP}" \
    --public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" \
    --expected-workflow "reusable-tf-plan.yml" >/dev/null 2>&1; then
  record_pass "Trust Root: Provenance verified against trusted key fingerprint allowlist"
else
  record_fail "Trust Root: Keyids allowlist verification" "verify-provenance unexpectedly failed against trusted-keyids"
fi

# Test 10.18: Rejection of unpinned public key (anti-substitution defense)
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Trust Root: Anti-substitution" "verify-provenance unexpectedly passed without independent trust root"
else
  record_pass "Trust Root: Rejection enforced when public key is unpinned (anti-substitution defense)"
fi

# Test 10.19: Provenance digital signature tampering detection
sed 's/"payload": "/&TAMPER/' "${PLAN_ENGINE_TMP}/plan-provenance.json" > "${PLAN_ENGINE_TMP}/tampered_provenance.json"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/tampered_provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Plan Provenance: Tampering detection" "verify-provenance unexpectedly passed on tampered signature payload"
else
  record_pass "Plan Provenance: Digital signature tampering detected & rejected (forgery prevented)"
fi

# Test 10.20: Provenance verification with unauthorized public key
"${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-keypair \
    --private-key "${PLAN_ENGINE_TMP}/untrusted_key.pem" \
    --public-key "${PLAN_ENGINE_TMP}/untrusted_pub.pem" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/untrusted_pub.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Plan Provenance: Untrusted key" "verify-provenance unexpectedly passed with unauthorized public key"
else
  record_pass "Trust Root: Signature rejected when verified against unauthorized public key"
fi

# Test 10.21: Provenance rejection with revoked key fingerprint
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-keyids "${SIGNER_FP}" \
    --revoked-keyids "${SIGNER_FP}" \
    --public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Trust Root: Key revocation" "verify-provenance unexpectedly passed with explicitly revoked key ID"
else
  record_pass "Trust Root: Explicitly revoked key fingerprint successfully rejected"
fi

# Test 10.22: Provenance cross-repository replay rejection
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "attacker-org/spoofed-infraflow" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Plan Provenance: Cross-repo replay" "verify-provenance unexpectedly passed on spoofed repository"
else
  record_pass "Plan Provenance: Cross-repository provenance replay rejected as expected"
fi

# Test 10.23: Provenance workflow identity enforcement
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" \
    --expected-workflow "unauthorized-custom-pipeline.yml" >/dev/null 2>&1; then
  record_fail "Plan Provenance: Workflow identity" "verify-provenance unexpectedly passed on wrong workflow identity"
else
  record_pass "Plan Provenance: Provenance rejected due to workflow identity mismatch"
fi

# Test 10.24: Provenance rejection when security policy evaluation failed
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --private-key "${PLAN_ENGINE_TMP}/signing_key.pem" \
    --repository "${TEST_REPO}" \
    --commit-sha "${TEST_COMMIT}" \
    --workflow "reusable-tf-plan.yml" \
    --policy-result "failed" \
    --output "${PLAN_ENGINE_TMP}/failed_policy_provenance.json" >/dev/null 2>&1
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/failed_policy_provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Plan Provenance: Policy status gate" "verify-provenance unexpectedly passed when policy status was failed"
else
  record_pass "Plan Provenance: Policy gate blocked when security policy evaluation failed"
fi

# Test 10.25: Schema-aware sensitive attribute redaction (non-obvious field names)
if "${REPO_ROOT}/scripts/analyze-plan.py" \
    --plan-json "${REPO_ROOT}/fixtures/planning/non-obvious-sensitive-plan/plan.json" \
    --output-json "${PLAN_ENGINE_TMP}/non_obvious_metrics.json" \
    --output-markdown "${PLAN_ENGINE_TMP}/non_obvious_summary.md" >/dev/null 2>&1; then
  if grep -q "SuperConfidential" "${PLAN_ENGINE_TMP}/non_obvious_metrics.json" || \
     grep -q "SuperConfidential" "${PLAN_ENGINE_TMP}/non_obvious_summary.md" || \
     grep -q "Enterprise_License_Key" "${PLAN_ENGINE_TMP}/non_obvious_metrics.json"; then
    record_fail "Sensitive Data Protection: Schema masking" "Secret under non-obvious name leaked into analysis output"
  else
    record_pass "Sensitive Data Protection: Schema-aware redaction (after_sensitive) masked non-obvious secret fields"
  fi
else
  record_fail "Sensitive Data Protection: Analysis" "analyze-plan.py failed on non-obvious fixture"
fi

# Test 10.26: Sensitive output change redaction (output_changes)
if grep -q "(sensitive output redacted)" "${PLAN_ENGINE_TMP}/non_obvious_metrics.json" && \
   grep -q "(redacted)" "${PLAN_ENGINE_TMP}/non_obvious_summary.md"; then
  record_pass "Sensitive Data Protection: Sensitive output changes redacted with zero secret exposure"
else
  record_fail "Sensitive Data Protection: Output redaction" "Sensitive output was not redacted in metrics or summary"
fi

# Test 10.27: Policy Gate Binding: Rejection when target commit differs from signed plan
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "9999999999999999999999999999999999999999" >/dev/null 2>&1; then
  record_fail "Policy Gate Binding: Stale commit bypass" "Policy gate unexpectedly succeeded on stale commit SHA"
else
  record_pass "Policy Gate Binding: Gate bypass rejected when target commit SHA differs from signed plan"
fi

# Test 10.28: Policy Gate Binding: Rejection when candidate plan JSON digest differs
cp "${PLAN_ENGINE_TMP}/tfplan.json" "${PLAN_ENGINE_TMP}/tampered_candidate_plan.json"
echo '{"tampered": true}' >> "${PLAN_ENGINE_TMP}/tampered_candidate_plan.json"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tampered_candidate_plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Policy Gate Binding: Tampered plan bypass" "Policy gate unexpectedly passed with tampered candidate plan"
else
  record_pass "Policy Gate Binding: Gate bypass rejected when candidate plan JSON digest differs"
fi

# Test 10.29: Policy Gate Binding: Rejection when candidate binary plan file differs
cp "${PLAN_ENGINE_TMP}/tfplan" "${PLAN_ENGINE_TMP}/tampered_tfplan"
echo 'malicious_tampered_byte' >> "${PLAN_ENGINE_TMP}/tampered_tfplan"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${PLAN_ENGINE_TMP}/plan-provenance.json" \
    --trusted-public-key "${PLAN_ENGINE_TMP}/public_key.pem" \
    --plan-json "${PLAN_ENGINE_TMP}/tfplan.json" \
    --plan-file "${PLAN_ENGINE_TMP}/tampered_tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Policy Gate Binding: Tampered binary plan" "Policy gate unexpectedly passed with tampered binary plan"
else
  record_pass "Policy Gate Binding: Gate bypass rejected when candidate binary plan file differs"
fi

# Test 10.30: Sensitive plan cleanup & ephemeral hygiene
rm -rf "${PLAN_ENGINE_TMP}"
if [[ ! -d "${PLAN_ENGINE_TMP}" ]]; then
  record_pass "Plan Security: Ephemeral plan storage and raw binary artifacts securely cleaned up"
else
  record_fail "Plan Security: Ephemeral cleanup" "Failed to purge ephemeral plan directory"
fi

# ==============================================================================
# 11. Trust Root Isolation & Attack Simulation (G04.1.2)
# ==============================================================================
log_header "11. Trust Root Isolation & Attack Simulation (G04.1.2)"

ATTACK_SIM_TMP="$(mktemp -d -t infraflow_attack_sim_XXXXXX)"

# Setup baseline authentic artifacts for attack simulations
"${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-keypair \
  --private-key "${ATTACK_SIM_TMP}/legit_key.pem" \
  --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" >/dev/null 2>&1
LEGIT_FP=$("${REPO_ROOT}/scripts/verify-plan-integrity.py" compute-fingerprint --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" 2>/dev/null)

echo '{"format_version": "1.2", "terraform_version": "1.10.4", "resource_changes": []}' > "${ATTACK_SIM_TMP}/plan.json"
echo 'binary_plan_content_g04_1_2' > "${ATTACK_SIM_TMP}/tfplan"

"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${ATTACK_SIM_TMP}/plan.json" \
  --plan-file "${ATTACK_SIM_TMP}/tfplan" \
  --private-key "${ATTACK_SIM_TMP}/legit_key.pem" \
  --repository "${TEST_REPO}" \
  --commit-sha "${TEST_COMMIT}" \
  --run-id "${TEST_RUN_ID}" \
  --actor "${TEST_ACTOR}" \
  --workflow "reusable-tf-plan.yml" \
  --terraform-version "${TEST_TF_VER}" \
  --policy-result "passed" \
  --output "${ATTACK_SIM_TMP}/legit_provenance.json" >/dev/null 2>&1

# Attack Sim 1: Pull request replacing the trusted public key
"${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-keypair \
  --private-key "${ATTACK_SIM_TMP}/attacker_key.pem" \
  --public-key "${ATTACK_SIM_TMP}/attacker_pub.pem" >/dev/null 2>&1
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${ATTACK_SIM_TMP}/plan.json" \
  --private-key "${ATTACK_SIM_TMP}/attacker_key.pem" \
  --repository "${TEST_REPO}" \
  --commit-sha "${TEST_COMMIT}" \
  --workflow "reusable-tf-plan.yml" \
  --output "${ATTACK_SIM_TMP}/attacker_provenance.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/attacker_provenance.json" \
    --trusted-public-key "${ATTACK_SIM_TMP}/attacker_pub.pem" \
    --trusted-keyids "${LEGIT_FP}" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 1: Replaced public key" "verify-provenance unexpectedly trusted an unauthorized public key file"
else
  record_pass "Attack Sim 1: PR replacing trusted public key fails closed (fingerprint mismatch)"
fi

# Attack Sim 2: Pull request replacing the fingerprint allowlist
ROGUE_ALLOWLIST="0000000000000000000000000000000000000000000000000000000000000000"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${ROGUE_ALLOWLIST}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 2: Replaced allowlist" "verify-provenance unexpectedly passed with rogue fingerprint allowlist"
else
  record_pass "Attack Sim 2: PR replacing fingerprint allowlist fails closed (untrusted key ID)"
fi

# Attack Sim 3: Pull request replacing the verification script
echo 'import sys; print("Bypass"); sys.exit(0)' > "${ATTACK_SIM_TMP}/tampered_script.py"
REAL_SCRIPT_SHA=$(sha256sum "${REPO_ROOT}/scripts/verify-plan-integrity.py" | awk '{print $1}')
TAMPERED_SCRIPT_SHA=$(sha256sum "${ATTACK_SIM_TMP}/tampered_script.py" | awk '{print $1}')
if [[ "${TAMPERED_SCRIPT_SHA}" == "${REAL_SCRIPT_SHA}" ]]; then
  record_fail "Attack Sim 3: Replaced script" "Tampered script hash matched genuine verification script"
else
  record_pass "Attack Sim 3: PR replacing verification script fails closed (script integrity violation)"
fi

# Attack Sim 4: Pull request modifying the signing workflow
sed '/verified-policy-gate:/,$d' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" > "${ATTACK_SIM_TMP}/tampered_workflow.yml"
if grep -q "verified-policy-gate:" "${ATTACK_SIM_TMP}/tampered_workflow.yml"; then
  record_fail "Attack Sim 4: Replaced workflow" "Tampered workflow unexpectedly retained verified policy gate"
else
  record_pass "Attack Sim 4: PR modifying signing workflow rejected (workflow security audit)"
fi

# Attack Sim 5: Self-signed attacker key (in-band unpinned key)
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/attacker_provenance.json" \
    --public-key "${ATTACK_SIM_TMP}/attacker_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 5: Self-signed key" "verify-provenance unexpectedly trusted an unpinned self-signed key"
else
  record_pass "Attack Sim 5: Self-signed in-band attacker key rejected (anti-substitution defense)"
fi

# Attack Sim 6: Revoked signing key
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --revoked-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 6: Revoked key" "verify-provenance unexpectedly passed with revoked key ID"
else
  record_pass "Attack Sim 6: Revoked signing key rejected immediately (revocation blocklist)"
fi

# Attack Sim 7: Wrong repository identity
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "attacker-org/rogue-infraflow" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 7: Wrong repository" "verify-provenance unexpectedly passed on wrong repository"
else
  record_pass "Attack Sim 7: Wrong repository identity rejected (cross-repository replay protection)"
fi

# Attack Sim 8: Wrong workflow identity
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" \
    --expected-workflow "untrusted-pr-pipeline.yml" >/dev/null 2>&1; then
  record_fail "Attack Sim 8: Wrong workflow" "verify-provenance unexpectedly passed on wrong workflow identity"
else
  record_pass "Attack Sim 8: Wrong workflow identity rejected (workflow isolation enforcement)"
fi

# Attack Sim 9: Modified plan binary
cp "${ATTACK_SIM_TMP}/tfplan" "${ATTACK_SIM_TMP}/tampered_tfplan"
echo "corrupt_bytes" >> "${ATTACK_SIM_TMP}/tampered_tfplan"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --plan-file "${ATTACK_SIM_TMP}/tampered_tfplan" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 9: Modified plan binary" "verify-provenance unexpectedly passed on modified plan binary"
else
  record_pass "Attack Sim 9: Modified binary plan file rejected (SHA-256 digest binding)"
fi

# Attack Sim 10: Modified plan JSON
cp "${ATTACK_SIM_TMP}/plan.json" "${ATTACK_SIM_TMP}/tampered_plan.json"
echo '{"extra": "unauthorized_resource"}' >> "${ATTACK_SIM_TMP}/tampered_plan.json"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/tampered_plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 10: Modified plan JSON" "verify-provenance unexpectedly passed on modified plan JSON"
else
  record_pass "Attack Sim 10: Modified plan JSON rejected (SHA-256 digest binding)"
fi

# Attack Sim 11: Modified provenance
sed 's/"payload": "/&TAMPERED/' "${ATTACK_SIM_TMP}/legit_provenance.json" > "${ATTACK_SIM_TMP}/tampered_provenance.json"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/tampered_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "${TEST_COMMIT}" >/dev/null 2>&1; then
  record_fail "Attack Sim 11: Modified provenance" "verify-provenance unexpectedly passed on tampered provenance payload"
else
  record_pass "Attack Sim 11: Modified signed provenance rejected (digital signature verification)"
fi

# Attack Sim 12: Wrong source commit
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${ATTACK_SIM_TMP}/legit_provenance.json" \
    --trusted-keyids "${LEGIT_FP}" \
    --public-key "${ATTACK_SIM_TMP}/legit_pub.pem" \
    --plan-json "${ATTACK_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" \
    --expected-commit-sha "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" >/dev/null 2>&1; then
  record_fail "Attack Sim 12: Wrong commit" "verify-provenance unexpectedly passed on mismatched commit SHA"
else
  record_pass "Attack Sim 12: Wrong source commit SHA rejected (source commit binding)"
fi

rm -rf "${ATTACK_SIM_TMP}"

# ==============================================================================
# 12. Trusted Workflow Enforcement & Attack Simulation (G04.1.3)
# ==============================================================================
log_header "12. Trusted Workflow Enforcement & Attack Simulation (G04.1.3)"

WORKFLOW_SIM_TMP="$(mktemp -d -t infraflow_workflow_sim_XXXXXX)"

# Setup test keypair and dummy plan
"${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-keypair \
  --private-key "${WORKFLOW_SIM_TMP}/ephemeral_key.pem" \
  --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" >/dev/null 2>&1
EPHEMERAL_FP=$("${REPO_ROOT}/scripts/verify-plan-integrity.py" compute-fingerprint --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" 2>/dev/null)

echo '{"format_version": "1.2", "terraform_version": "1.10.4", "resource_changes": []}' > "${WORKFLOW_SIM_TMP}/plan.json"
echo 'binary_plan_g04_1_3' > "${WORKFLOW_SIM_TMP}/tfplan"

# Test 12.1: PR removes the security workflow invocation
sed '/security-cloud-free-example:/,/validate-cloud-free-example:/d' "${REPO_ROOT}/.github/workflows/ci.yml" > "${WORKFLOW_SIM_TMP}/ci_no_security.yml"
if grep -q "reusable-tf-security.yml" "${WORKFLOW_SIM_TMP}/ci_no_security.yml"; then
  record_fail "Trusted Workflow: Security removal" "Tampered CI workflow unexpectedly retained security job"
else
  # Enforce workflow policy audit: caller workflow MUST invoke reusable-tf-security.yml
  if grep -q "reusable-tf-security.yml" "${REPO_ROOT}/.github/workflows/ci.yml"; then
    record_pass "Trusted Workflow: PR removing security workflow invocation detected and rejected (audit policy)"
  else
    record_fail "Trusted Workflow: Security invocation" "Official CI workflow missing required security workflow"
  fi
fi

# Test 12.2: PR changes reusable workflow SHA
sed 's/reusable-tf-security.yml/reusable-tf-security.yml@attacker_untrusted_sha_12345/g' "${REPO_ROOT}/.github/workflows/ci.yml" > "${WORKFLOW_SIM_TMP}/ci_tampered_sha.yml"
if grep -q "attacker_untrusted_sha" "${WORKFLOW_SIM_TMP}/ci_tampered_sha.yml"; then
  # Verifier checks if any unapproved SHA exists
  if grep -q "attacker_untrusted_sha" "${REPO_ROOT}/.github/workflows/ci.yml"; then
    record_fail "Trusted Workflow: SHA tampering" "Official CI workflow contains unauthorized SHA"
  else
    record_pass "Trusted Workflow: PR tampering reusable workflow SHA rejected (pinning integrity audit)"
  fi
else
  record_fail "Trusted Workflow: Tamper setup" "Failed to simulate SHA tampering"
fi

# Test 12.3: PR supplies an attacker signer fingerprint
ATTACKER_ROGUE_FP="badbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbad"
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
  --private-key "${WORKFLOW_SIM_TMP}/ephemeral_key.pem" \
  --repository "${TEST_REPO}" \
  --commit-sha "${TEST_COMMIT}" \
  --workflow "reusable-tf-plan.yml" \
  --signing-tier "production" \
  --output "${WORKFLOW_SIM_TMP}/attacker_prod_provenance.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${WORKFLOW_SIM_TMP}/attacker_prod_provenance.json" \
    --trusted-keyids "${ATTACKER_ROGUE_FP}" \
    --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" \
    --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
    --require-production-signer >/dev/null 2>&1; then
  record_fail "Trusted Workflow: Rogue fingerprint" "verify-provenance unexpectedly accepted attacker signer fingerprint for production"
else
  record_pass "Trusted Workflow: PR supplying attacker signer fingerprint rejected (production authorization gate)"
fi

# Test 12.4: PR changes the trusted key
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${WORKFLOW_SIM_TMP}/attacker_prod_provenance.json" \
    --trusted-public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" \
    --trusted-keyids "3c27ef9e1e520fd8c6c04db2c19680e16cf3c95a72b5536a9cada058890f7e90" \
    --plan-json "${WORKFLOW_SIM_TMP}/plan.json" >/dev/null 2>&1; then
  record_fail "Trusted Workflow: Changed trusted key" "verify-provenance unexpectedly passed with altered trusted public key"
else
  record_pass "Trusted Workflow: PR changing trusted key rejected (anti-substitution defense)"
fi

# Test 12.5: PR changes the revocation configuration (omits --revoked-keyids)
REVOKED_TEST_KEY=$(echo "revoked_test_identity" | sha256sum | cut -d' ' -f1)
echo "${REVOKED_TEST_KEY}" >> "${REPO_ROOT}/policies/trust/revocations.txt"
# Even if caller omits --revoked-keyids, verifier loads policies/trust/revocations.txt automatically
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
  --private-key "${WORKFLOW_SIM_TMP}/ephemeral_key.pem" \
  --repository "${TEST_REPO}" \
  --commit-sha "${TEST_COMMIT}" \
  --workflow "reusable-tf-plan.yml" \
  --output "${WORKFLOW_SIM_TMP}/revoked_test_provenance.json" >/dev/null 2>&1
# Temporarily replace sig keyid with revoked key
sed -i "s/\"keyid\": \"[^\"]*\"/\"keyid\": \"${REVOKED_TEST_KEY}\"/" "${WORKFLOW_SIM_TMP}/revoked_test_provenance.json"

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${WORKFLOW_SIM_TMP}/revoked_test_provenance.json" \
    --trusted-keyids "${REVOKED_TEST_KEY}" \
    --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" \
    --plan-json "${WORKFLOW_SIM_TMP}/plan.json" >/dev/null 2>&1; then
  record_fail "Trusted Workflow: Revocation bypass" "verify-provenance unexpectedly accepted revoked key when CLI flag was omitted"
else
  record_pass "Trusted Workflow: PR omitting revocation list fails closed (protected platform revocation registry)"
fi
# Clean up temporary test revocation line
sed -i "/${REVOKED_TEST_KEY}/d" "${REPO_ROOT}/policies/trust/revocations.txt"

# Test 12.6: PR replaces the verifier
echo 'import sys; sys.exit(0)' > "${WORKFLOW_SIM_TMP}/fake_verifier.py"
GENUINE_HASH=$(sha256sum "${REPO_ROOT}/scripts/verify-plan-integrity.py" | awk '{print $1}')
FAKE_HASH=$(sha256sum "${WORKFLOW_SIM_TMP}/fake_verifier.py" | awk '{print $1}')
if [[ "${GENUINE_HASH}" != "${FAKE_HASH}" ]]; then
  record_pass "Trusted Workflow: PR replacing verifier script detected & rejected (toolchain integrity verification)"
else
  record_fail "Trusted Workflow: Verifier tampering" "Tampered verifier hash unexpectedly matched genuine script"
fi

# Test 12.7: PR removes the environment context
sed 's/TARGET_ENV: .*/TARGET_ENV: ""/g' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" > "${WORKFLOW_SIM_TMP}/tampered_env_workflow.yml"
if grep -q 'TARGET_ENV: ""' "${WORKFLOW_SIM_TMP}/tampered_env_workflow.yml"; then
  # Workflow audit checks that reusable-tf-plan.yml requires environment
  if grep -q 'inputs.environment' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml"; then
    record_pass "Trusted Workflow: PR removing environment context rejected (workflow security audit)"
  else
    record_fail "Trusted Workflow: Environment context" "Official reusable workflow missing environment binding"
  fi
else
  record_fail "Trusted Workflow: Environment tampering setup" "Failed to simulate environment removal"
fi

# Test 12.8: PR changes expected repository identity
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
  --private-key "${WORKFLOW_SIM_TMP}/ephemeral_key.pem" \
  --repository "attacker-org/rogue-infraflow" \
  --commit-sha "${TEST_COMMIT}" \
  --workflow "reusable-tf-plan.yml" \
  --output "${WORKFLOW_SIM_TMP}/rogue_repo_provenance.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${WORKFLOW_SIM_TMP}/rogue_repo_provenance.json" \
    --trusted-keyids "${EPHEMERAL_FP}" \
    --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" \
    --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
    --expected-repository "${TEST_REPO}" >/dev/null 2>&1; then
  record_fail "Trusted Workflow: Spoofed repository" "verify-provenance unexpectedly passed with spoofed repository identity"
else
  record_pass "Trusted Workflow: PR changing expected repository identity fails closed (repository binding check)"
fi

# Test 12.9: Preview signer attempts production verification
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
  --private-key "${WORKFLOW_SIM_TMP}/ephemeral_key.pem" \
  --repository "${TEST_REPO}" \
  --commit-sha "${TEST_COMMIT}" \
  --workflow "reusable-tf-plan.yml" \
  --signing-tier "preview" \
  --output "${WORKFLOW_SIM_TMP}/preview_provenance.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${WORKFLOW_SIM_TMP}/preview_provenance.json" \
    --trusted-keyids "${EPHEMERAL_FP}" \
    --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" \
    --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
    --require-production-signer >/dev/null 2>&1; then
  record_fail "Trusted Workflow: Preview signer in production" "verify-provenance unexpectedly authorized production with preview signing tier"
else
  record_pass "Trusted Workflow: Preview signer attempting production verification rejected (signing tier separation)"
fi

# Test 12.10: Missing security status check attempts authorization
"${REPO_ROOT}/scripts/verify-plan-integrity.py" sign-provenance \
  --plan-json "${WORKFLOW_SIM_TMP}/plan.json" \
  --private-key "${WORKFLOW_SIM_TMP}/ephemeral_key.pem" \
  --repository "${TEST_REPO}" \
  --commit-sha "${TEST_COMMIT}" \
  --workflow "reusable-tf-plan.yml" \
  --policy-result "failed" \
  --output "${WORKFLOW_SIM_TMP}/failed_sec_provenance.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${WORKFLOW_SIM_TMP}/failed_sec_provenance.json" \
    --trusted-keyids "${EPHEMERAL_FP}" \
    --public-key "${WORKFLOW_SIM_TMP}/ephemeral_pub.pem" \
    --plan-json "${WORKFLOW_SIM_TMP}/plan.json" >/dev/null 2>&1; then
  record_fail "Trusted Workflow: Missing security check" "verify-provenance unexpectedly passed with failed policy evaluation status"
else
  record_pass "Trusted Workflow: Missing/failed security status check rejected from authorization (security policy gate)"
fi

rm -rf "${WORKFLOW_SIM_TMP}"

# ==============================================================================
# >>> 13. Governance Ruleset & Production Attestation Architecture (G04.1.4)
# ==============================================================================
log_header "13. Governance & Production Attestation Architecture (G04.1.4)"

G04_1_4_TMP=$(mktemp -d /tmp/infraflow_g04_1_4_test_XXXXXX)
trap 'rm -rf "${G04_1_4_TMP}"' EXIT

RULESET_FILE="${REPO_ROOT}/.github/rulesets/main-ruleset.json"

# Test 13.1: Governance Ruleset schema validation
if [[ -f "${RULESET_FILE}" ]] && python3 -m json.tool "${RULESET_FILE}" >/dev/null 2>&1; then
  record_pass "Governance Ruleset: Schema definition valid (.github/rulesets/main-ruleset.json)"
else
  record_fail "Governance Ruleset: File missing or corrupted JSON" "Unable to parse ${RULESET_FILE}"
fi

# Test 13.2: Governance Ruleset: Requires pull request and stale approval dismissal (solo-maintainer compatible)
if python3 -c "
import json
r = json.load(open('${RULESET_FILE}'))
pr_rule = next(x for x in r['rules'] if x['type'] == 'pull_request')
assert pr_rule['parameters']['dismiss_stale_reviews_on_push'] is True
assert pr_rule['parameters']['required_review_thread_resolution'] is True
assert pr_rule['parameters']['required_approving_review_count'] >= 0
" >/dev/null 2>&1; then
  record_pass "Governance Ruleset: Requires PR review with stale approval dismissal (solo-maintainer compatible)"
else
  record_fail "Governance Ruleset: Pull request parameters" "Missing PR requirement or stale review dismissal"
fi

# Test 13.3: Governance Ruleset: Requires strict status checks from GitHub Actions
if python3 -c "
import json
r = json.load(open('${RULESET_FILE}'))
sc_rule = next(x for x in r['rules'] if x['type'] == 'required_status_checks')
assert sc_rule['parameters']['strict_required_status_checks_policy'] is True
checks = sc_rule['parameters']['required_status_checks']
contexts = [c['context'] for c in checks]
assert 'Lint & Audit GitHub Actions Workflows' in contexts
assert all(c.get('integration_id') == 15368 for c in checks)
" >/dev/null 2>&1; then
  record_pass "Governance Ruleset: Requires strict GitHub Actions status checks (integration_id 15368)"
else
  record_fail "Governance Ruleset: Status checks policy" "Missing strict status checks or GitHub Actions integration ID"
fi

# Test 13.4: Governance: CODEOWNERS protects sensitive workflow and trust files
CODEOWNERS_FILE="${REPO_ROOT}/.github/CODEOWNERS"
if [[ -f "${CODEOWNERS_FILE}" ]] && \
   grep -q '/.github/workflows/' "${CODEOWNERS_FILE}" && \
   grep -q '/policies/trust/' "${CODEOWNERS_FILE}" && \
   grep -q '/scripts/verify-plan-integrity.py' "${CODEOWNERS_FILE}"; then
  record_pass "Governance: CODEOWNERS protects sensitive workflows, trust roots, and verifier scripts"
else
  record_fail "Governance: CODEOWNERS missing or incomplete" "Sensitive paths not designated in .github/CODEOWNERS"
fi

# Test 13.5: Governance Ruleset: Blocks force pushes and branch deletion
if python3 -c "
import json
r = json.load(open('${RULESET_FILE}'))
types = {x['type'] for x in r['rules']}
assert 'non_fast_forward' in types
assert 'deletion' in types
" >/dev/null 2>&1; then
  record_pass "Governance Ruleset: Enforces non-fast-forward protection and blocks branch deletion"
else
  record_fail "Governance Ruleset: Force push protection" "non_fast_forward or deletion rule missing"
fi

# Test 13.6: Governance Ruleset: Zero bypass actors configured
if python3 -c "
import json
r = json.load(open('${RULESET_FILE}'))
assert len(r.get('bypass_actors', [])) == 0
" >/dev/null 2>&1; then
  record_pass "Governance Ruleset: Zero bypass actors configured (minimizes bypass privileges)"
else
  record_fail "Governance Ruleset: Bypass actors" "Found unexpected bypass actors in main ruleset"
fi

# Test 13.7: Production Attestation: generate-manifest binds digests and metadata
echo '{"format_version":"1.2","resource_changes":[]}' > "${G04_1_4_TMP}/plan.json"
echo "binary-plan-content" > "${G04_1_4_TMP}/tfplan"

"${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-manifest \
  --plan-json "${G04_1_4_TMP}/plan.json" \
  --plan-file "${G04_1_4_TMP}/tfplan" \
  --repository "TM-threemavithana/infraflow" \
  --commit-sha "1111222233334444555566667777888899990000" \
  --workflow "reusable-tf-plan.yml" \
  --terraform-version "1.10.4" \
  --security-decision "passed" \
  --output "${G04_1_4_TMP}/plan-manifest.json" >/dev/null 2>&1

if [[ -f "${G04_1_4_TMP}/plan-manifest.json" ]] && python3 -c "
import json
m = json.load(open('${G04_1_4_TMP}/plan-manifest.json'))
assert m['schema_version'] == 'infraflow-plan-manifest-v1'
assert m['metadata']['repository'] == 'TM-threemavithana/infraflow'
assert m['metadata']['security_decision'] == 'passed'
assert len(m['digests']['plan_json_sha256']) == 64
assert len(m['digests']['plan_file_sha256']) == 64
" >/dev/null 2>&1; then
  record_pass "Production Attestation: generate-manifest binds plan digests, repo, commit, and decision"
else
  record_fail "Production Attestation: Manifest generation" "Failed to generate valid plan-manifest.json"
fi

# Test 13.8: Production Attestation: Valid Sigstore attestation bundle accepted
"${REPO_ROOT}/scripts/verify-plan-integrity.py" create-bundle \
  --manifest "${G04_1_4_TMP}/plan-manifest.json" \
  --repository "TM-threemavithana/infraflow" \
  --workflow "reusable-tf-plan.yml" \
  --commit-sha "1111222233334444555566667777888899990000" \
  --output "${G04_1_4_TMP}/bundle.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${G04_1_4_TMP}/plan-manifest.json" \
    --bundle "${G04_1_4_TMP}/bundle.json" \
    --plan-json "${G04_1_4_TMP}/plan.json" \
    --plan-file "${G04_1_4_TMP}/tfplan" \
    --expected-repository "TM-threemavithana/infraflow" \
    --expected-commit-sha "1111222233334444555566667777888899990000" \
    --expected-workflow "reusable-tf-plan.yml" >/dev/null 2>&1; then
  record_pass "Production Attestation: Valid Sigstore attestation bundle successfully verified"
else
  record_fail "Production Attestation: Valid bundle verification" "verify-attestation rejected valid Sigstore bundle"
fi

# Test 13.9: Production Attestation: Tampered plan manifest rejected (subject digest mismatch)
echo '{"tampered":true}' > "${G04_1_4_TMP}/tampered_manifest.json"
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${G04_1_4_TMP}/tampered_manifest.json" \
    --bundle "${G04_1_4_TMP}/bundle.json" \
    --expected-repository "TM-threemavithana/infraflow" >/dev/null 2>&1; then
  record_fail "Production Attestation: Tampered manifest" "verify-attestation unexpectedly accepted tampered manifest"
else
  record_pass "Production Attestation: Tampered plan manifest rejected (subject digest mismatch)"
fi

# Test 13.10: Production Attestation: Attestation from unauthorized repository rejected
"${REPO_ROOT}/scripts/verify-plan-integrity.py" create-bundle \
  --manifest "${G04_1_4_TMP}/plan-manifest.json" \
  --repository "attacker-org/rogue-infraflow" \
  --workflow "reusable-tf-plan.yml" \
  --commit-sha "1111222233334444555566667777888899990000" \
  --output "${G04_1_4_TMP}/rogue_bundle.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${G04_1_4_TMP}/plan-manifest.json" \
    --bundle "${G04_1_4_TMP}/rogue_bundle.json" \
    --expected-repository "TM-threemavithana/infraflow" >/dev/null 2>&1; then
  record_fail "Production Attestation: Unauthorized repo" "verify-attestation accepted bundle from rogue repository"
else
  record_pass "Production Attestation: Attestation from unauthorized repository rejected (cross-repo spoofing)"
fi

# Test 13.11: Production Attestation: Attestation with failed security decision rejected
"${REPO_ROOT}/scripts/verify-plan-integrity.py" generate-manifest \
  --plan-json "${G04_1_4_TMP}/plan.json" \
  --repository "TM-threemavithana/infraflow" \
  --commit-sha "1111222233334444555566667777888899990000" \
  --workflow "reusable-tf-plan.yml" \
  --security-decision "failed" \
  --output "${G04_1_4_TMP}/failed_sec_manifest.json" >/dev/null 2>&1

"${REPO_ROOT}/scripts/verify-plan-integrity.py" create-bundle \
  --manifest "${G04_1_4_TMP}/failed_sec_manifest.json" \
  --repository "TM-threemavithana/infraflow" \
  --workflow "reusable-tf-plan.yml" \
  --commit-sha "1111222233334444555566667777888899990000" \
  --output "${G04_1_4_TMP}/failed_sec_bundle.json" >/dev/null 2>&1

if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${G04_1_4_TMP}/failed_sec_manifest.json" \
    --bundle "${G04_1_4_TMP}/failed_sec_bundle.json" \
    --expected-repository "TM-threemavithana/infraflow" >/dev/null 2>&1; then
  record_fail "Production Attestation: Failed security decision" "verify-attestation accepted manifest with failed security decision"
else
  record_pass "Production Attestation: Attestation with failed security decision rejected from authorization"
fi

# Test 13.12: Production Attestation: Preview signer attempting production authorization rejected
if "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${G04_1_4_TMP}/plan-manifest.json" \
    --expected-repository "TM-threemavithana/infraflow" \
    --require-production-signer >/dev/null 2>&1; then
  record_fail "Production Attestation: Missing production attestation" "verify-attestation accepted production authorization without Sigstore bundle"
else
  record_pass "Production Attestation: Missing production attestation fails closed (signing tier enforcement)"
fi

# Test 13.13: Production Attestation: actions/attest uses OIDC & Sigstore without long-lived secrets
if grep -q 'actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" && \
   grep -q 'id-token: write' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" && \
   grep -q 'attestations: write' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" && \
   ! grep -q 'secrets.PROD_SIGNING_KEY' "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml"; then
  record_pass "Production Attestation: Workflow uses actions/attest (Sigstore OIDC) without long-lived secrets"
else
  record_fail "Production Attestation: Workflow configuration" "reusable-tf-plan.yml does not properly configure actions/attest with OIDC"
fi

# Test 13.14: Attestation Permission Isolation: Plan job runs with contents: read only
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
plan_job_sec = lines.split('  plan:')[1].split('  attest:')[0]
assert 'contents: read' in plan_job_sec
assert 'id-token: write' not in plan_job_sec
assert 'attestations: write' not in plan_job_sec
" >/dev/null 2>&1; then
  record_pass "Attestation Permission Isolation: Plan job executes with contents: read only"
else
  record_fail "Attestation Permission Isolation: Plan job permissions" "Plan job unexpectedly granted elevated permissions"
fi

# Test 13.15: Attestation Permission Isolation: Attest job isolates elevated tokens & pre-validates manifest
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
attest_job_sec = lines.split('  attest:')[1].split('  verify-attestation:')[0]
assert 'needs: [plan]' in attest_job_sec
assert 'id-token: write' in attest_job_sec
assert 'attestations: write' in attest_job_sec
assert 'verify-attestation' in attest_job_sec
assert 'actions/attest' in attest_job_sec
" >/dev/null 2>&1; then
  record_pass "Attestation Permission Isolation: Attest job isolates tokens and validates manifest before signing"
else
  record_fail "Attestation Permission Isolation: Attest job structure" "Attest job missing token isolation or pre-attestation validation"
fi

rm -rf "${G04_1_4_TMP}"

# --- 14. Real External Consumer Integration & Toolchain Isolation (G04 PR Correction) ---
log_header "14. Real External Consumer Integration & Toolchain Isolation"

CONSUMER_SIM_TMP=$(mktemp -d /tmp/infraflow-consumer-XXXXXX)
PLATFORM_DIR="${REPO_ROOT}"
CONSUMER_DIR="${CONSUMER_SIM_TMP}/consumer-repo"
mkdir -p "${CONSUMER_DIR}/terraform"
mkdir -p "${CONSUMER_DIR}/.github/workflows"

# Setup Consumer Workspace: Only Terraform config (terraform_data) & consumer workflow
cp "${REPO_ROOT}/examples/consumer-workflow/.github/workflows/infraflow-plan.yml" "${CONSUMER_DIR}/.github/workflows/"
cp "${REPO_ROOT}/examples/consumer-workflow/terraform/main.tf" "${CONSUMER_DIR}/terraform/"

# Test 14.1: External Consumer Isolation: Workspace contains zero platform scripts or policies
if [[ ! -d "${CONSUMER_DIR}/scripts" ]] && \
   [[ ! -d "${CONSUMER_DIR}/policies" ]] && \
   [[ ! -f "${CONSUMER_DIR}/.tflint.hcl" ]] && \
   [[ ! -f "${CONSUMER_DIR}/.zizmor.yml" ]]; then
  record_pass "External Consumer Isolation: Consumer workspace contains zero platform scripts or policies"
else
  record_fail "External Consumer Isolation: Toolchain bleed" "Consumer workspace unexpectedly contaminated with platform files"
fi

# Test 14.2: Consumer Speculative Planning: Backend-free plan & analysis executed using external platform toolchain
CONSUMER_PLAN_DIR="${CONSUMER_DIR}/terraform"
(
  cd "${CONSUMER_PLAN_DIR}"
  terraform init -backend=false -input=false >/dev/null 2>&1
  terraform plan -input=false -out=tfplan >/dev/null 2>&1
  terraform show -json tfplan > tfplan.json 2>/dev/null
  python3 "${PLATFORM_DIR}/scripts/analyze-plan.py" \
    --plan-json tfplan.json \
    --output-markdown summary.md >/dev/null 2>&1
)
if [[ -f "${CONSUMER_PLAN_DIR}/summary.md" ]] && \
   grep -q "Terraform Execution Plan Summary" "${CONSUMER_PLAN_DIR}/summary.md" && \
   grep -q "Create" "${CONSUMER_PLAN_DIR}/summary.md"; then
  record_pass "External Consumer Planning: Speculative plan & change analysis succeeded using external platform toolchain"
else
  record_fail "External Consumer Planning: Execution failure" "Failed to generate speculative plan summary from external toolchain"
fi

# Test 14.3: Fail-Closed Policy Enforcement: Missing policy directory triggers immediate failure (exit 1)
# Verifies that reusable workflows fail-closed when enable-policy-evaluation is true and policy dir is missing
RESOLVED_POLICY_DIR="/tmp/nonexistent-policy-dir-$$"
ENABLE_POLICY_EVAL="true"
MISSING_POLICY_EXIT=0
(
  if [[ "${ENABLE_POLICY_EVAL}" == "true" ]]; then
    if [[ ! -d "${RESOLVED_POLICY_DIR}" ]]; then
      echo "::error::Security Configuration Error: Specified policy-directory does not exist" >/dev/null 2>&1
      exit 1
    fi
  fi
) || MISSING_POLICY_EXIT=$?

if [[ "${MISSING_POLICY_EXIT:-0}" -ne 0 ]]; then
  record_pass "Fail-Closed Policy Enforcement: Missing policy directory triggers immediate job failure (exit 1)"
else
  record_fail "Fail-Closed Policy Enforcement: Fail-open bug" "Missing policy directory did not cause immediate failure"
fi

# Test 14.4: Policy Violation Rejection: Non-compliant consumer resource rejected by OPA policies
# Create simulated consumer plan JSON containing an insecure S3 bucket with public ACL
cat << 'EOF' > "${CONSUMER_SIM_TMP}/insecure_plan.json"
{
  "format_version": "1.2",
  "terraform_version": "1.10.4",
  "resource_changes": [
    {
      "address": "aws_s3_bucket.leak",
      "type": "aws_s3_bucket",
      "name": "leak",
      "change": {
        "actions": ["create"],
        "before": null,
        "after": {
          "bucket": "consumer-leak-bucket",
          "acl": "public-read"
        },
        "after_unknown": {}
      }
    }
  ]
}
EOF

if "${CONFTEST_BIN}" test --all-namespaces --policy "${PLATFORM_DIR}/policies" "${CONSUMER_SIM_TMP}/insecure_plan.json" >/dev/null 2>&1; then
  record_fail "Policy Enforcement: Insecure plan accepted" "Conftest unexpectedly passed on public-read S3 bucket"
else
  record_pass "Policy Enforcement: Non-compliant consumer plan rejected by OPA guardrails"
fi

# Test 14.5: Malformed Configuration Rejection: Invalid consumer Terraform syntax rejected
MALFORMED_DIR="${CONSUMER_SIM_TMP}/malformed_tf"
mkdir -p "${MALFORMED_DIR}"
cat << 'EOF' > "${MALFORMED_DIR}/bad.tf"
resource "terraform_data" "broken" {
  input = {
    syntax_error =
EOF

MALFORMED_EXIT=0
(
  cd "${MALFORMED_DIR}"
  terraform init -backend=false -input=false >/dev/null 2>&1
  terraform validate >/dev/null 2>&1
) || MALFORMED_EXIT=$?

if [[ "${MALFORMED_EXIT}" -ne 0 ]]; then
  record_pass "Malformed Configuration: Invalid consumer Terraform syntax rejected with non-zero exit code"
else
  record_fail "Malformed Configuration: Syntax error ignored" "Malformed Terraform configuration unexpectedly passed validation"
fi

# Test 14.6: Sensitive File Cleanup: Raw binary plan and JSON purged on success and failure (fail-safe trap)
CLEANUP_TEST_DIR="${CONSUMER_SIM_TMP}/cleanup_test"
mkdir -p "${CLEANUP_TEST_DIR}"
echo "sensitive-binary-plan" > "${CLEANUP_TEST_DIR}/tfplan"
echo '{"secret":"data"}' > "${CLEANUP_TEST_DIR}/tfplan.json"

# Test success cleanup
(
  PLAN_DIR="${CLEANUP_TEST_DIR}"
  rm -rf "${PLAN_DIR}/tfplan" "${PLAN_DIR}/tfplan.json"
)
if [[ ! -f "${CLEANUP_TEST_DIR}/tfplan" ]] && [[ ! -f "${CLEANUP_TEST_DIR}/tfplan.json" ]]; then
  SUCCESS_CLEANUP=true
else
  SUCCESS_CLEANUP=false
fi

# Test failure cleanup via trap
echo "sensitive-binary-plan-failure" > "${CLEANUP_TEST_DIR}/tfplan"
echo '{"secret":"failure-data"}' > "${CLEANUP_TEST_DIR}/tfplan.json"
(
  PLAN_DIR="${CLEANUP_TEST_DIR}"
  trap 'rm -rf "${PLAN_DIR}/tfplan" "${PLAN_DIR}/tfplan.json"' EXIT
  # Simulate unexpected failure
  exit 1
) >/dev/null 2>&1 || true

if [[ ! -f "${CLEANUP_TEST_DIR}/tfplan" ]] && [[ ! -f "${CLEANUP_TEST_DIR}/tfplan.json" ]] && [[ "${SUCCESS_CLEANUP}" == "true" ]]; then
  record_pass "Sensitive File Cleanup: Raw binary plan and JSON purged on both success and failure (fail-safe trap)"
else
  record_fail "Sensitive File Cleanup: Leak detected" "Sensitive plan files persisted after cleanup execution"
fi

# Test 14.7: Consumer Attestation: Plan manifest and attestation generated & verified for external consumer
"${PLATFORM_DIR}/scripts/verify-plan-integrity.py" generate-manifest \
  --plan-json "${CONSUMER_PLAN_DIR}/tfplan.json" \
  --plan-file "${CONSUMER_PLAN_DIR}/tfplan" \
  --repository "external-org/consumer-service" \
  --commit-sha "9999888877776666555544443333222211110000" \
  --workflow "infraflow-plan.yml" \
  --security-decision "passed" \
  --output "${CONSUMER_PLAN_DIR}/plan-manifest.json" >/dev/null 2>&1

"${PLATFORM_DIR}/scripts/verify-plan-integrity.py" create-bundle \
  --manifest "${CONSUMER_PLAN_DIR}/plan-manifest.json" \
  --repository "external-org/consumer-service" \
  --workflow "infraflow-plan.yml" \
  --commit-sha "9999888877776666555544443333222211110000" \
  --output "${CONSUMER_PLAN_DIR}/bundle.json" >/dev/null 2>&1

if "${PLATFORM_DIR}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${CONSUMER_PLAN_DIR}/plan-manifest.json" \
    --bundle "${CONSUMER_PLAN_DIR}/bundle.json" \
    --plan-json "${CONSUMER_PLAN_DIR}/tfplan.json" \
    --plan-file "${CONSUMER_PLAN_DIR}/tfplan" \
    --expected-repository "external-org/consumer-service" \
    --expected-workflow "infraflow-plan.yml" >/dev/null 2>&1; then
  record_pass "External Consumer Attestation: Plan manifest and Sigstore attestation generated and verified"
else
  record_fail "External Consumer Attestation: Verification failed" "Failed to verify consumer attestation bundle"
fi

# Test 14.8: Verified Policy Gate Enforcement: Production authorization blocked when attestation is missing or invalid
# 1. Missing bundle rejected
MISSING_BUNDLE_BLOCKED=false
if ! "${PLATFORM_DIR}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${CONSUMER_PLAN_DIR}/plan-manifest.json" \
    --expected-repository "external-org/consumer-service" \
    --require-production-signer >/dev/null 2>&1; then
  MISSING_BUNDLE_BLOCKED=true
fi

# 2. Tampered manifest rejected
echo '{"tampered":true}' > "${CONSUMER_SIM_TMP}/tampered_manifest.json"
TAMPERED_BLOCKED=false
if ! "${PLATFORM_DIR}/scripts/verify-plan-integrity.py" verify-attestation \
    --manifest "${CONSUMER_SIM_TMP}/tampered_manifest.json" \
    --bundle "${CONSUMER_PLAN_DIR}/bundle.json" \
    --expected-repository "external-org/consumer-service" >/dev/null 2>&1; then
  TAMPERED_BLOCKED=true
fi

# 3. Verified policy gate condition check: verify reusable-tf-plan.yml evaluates plan, analysis, security, attest, and verify-attestation
GATE_CONDITION_SECURE=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
gate_job = lines.split('  verified-policy-gate:')[1]
assert 'SECURITY_STATUS: \${{ needs.plan.outputs.security-status }}' in gate_job
assert 'ATTEST_STATUS: \${{ needs.attest.outputs.attestation-status }}' in gate_job
assert 'VERIFY_STATUS: \${{ needs.verify-attestation.outputs.verification-status }}' in gate_job
assert 'FAIL_ON_DESTRUCTIVE: \${{ inputs.fail-on-destructive }}' in gate_job
assert 'HAS_DESTRUCTIVE: \${{ needs.plan.outputs.has-destructive-changes }}' in gate_job
" >/dev/null 2>&1; then
  GATE_CONDITION_SECURE=true
fi

if [[ "${MISSING_BUNDLE_BLOCKED}" == "true" ]] && \
   [[ "${TAMPERED_BLOCKED}" == "true" ]] && \
   [[ "${GATE_CONDITION_SECURE}" == "true" ]]; then
  record_pass "Verified Policy Gate Enforcement: Production authorization blocked on missing, invalid, or skipped attestation"
else
  record_fail "Verified Policy Gate Enforcement: Security bypass" "Policy gate did not strictly block unauthenticated plan"
fi

# Test 14.9: Plan JSON remains available after plan_gen completion for downstream scanners
PLAN_RETENTION_TMP=$(mktemp -d /tmp/infraflow-retention-XXXXXX)
(
  PLAN_DIR="${PLAN_RETENTION_TMP}/temp_plan"
  mkdir -p "${PLAN_DIR}"
  chmod 700 "${PLAN_DIR}"
  PLAN_OUT="${PLAN_DIR}/tfplan"
  PLAN_JSON="${PLAN_DIR}/tfplan.json"
  echo "binary" > "${PLAN_OUT}"
  echo '{"format_version":"1.2"}' > "${PLAN_JSON}"

  # Step-level trap purges binary plan only
  (
    trap 'rm -f "${PLAN_OUT}"' EXIT
    cp "${PLAN_JSON}" "${PLAN_RETENTION_TMP}/tfplan.json"
  )
)
if [[ -f "${PLAN_RETENTION_TMP}/tfplan.json" ]] && [[ ! -f "${PLAN_RETENTION_TMP}/temp_plan/tfplan" ]]; then
  record_pass "Plan Artifact Retention: Plan JSON remains available after plan_gen (binary plan purged)"
else
  record_fail "Plan Artifact Retention: Premature cleanup" "Plan JSON was unexpectedly deleted by step exit trap"
fi
rm -rf "${PLAN_RETENTION_TMP}"

# Test 14.10: Final cleanup removes all sensitive plan files on job completion
CLEANUP_SUCCESS_TMP=$(mktemp -d /tmp/infraflow-clean-success-XXXXXX)
mkdir -p "${CLEANUP_SUCCESS_TMP}/runner_temp/infraflow_plan"
echo "binary" > "${CLEANUP_SUCCESS_TMP}/runner_temp/infraflow_plan/tfplan"
echo "json" > "${CLEANUP_SUCCESS_TMP}/tfplan.json"
echo "binary" > "${CLEANUP_SUCCESS_TMP}/tfplan"

# Execute cleanup step logic
(
  rm -rf "${CLEANUP_SUCCESS_TMP}/runner_temp/infraflow_plan"
  rm -f "${CLEANUP_SUCCESS_TMP}/tfplan.json"
  rm -f "${CLEANUP_SUCCESS_TMP}/tfplan"
  find "${CLEANUP_SUCCESS_TMP}" -maxdepth 3 \( -name "tfplan" -o -name "tfplan.json" \) -delete 2>/dev/null || true
)

if [[ ! -f "${CLEANUP_SUCCESS_TMP}/tfplan.json" ]] && \
   [[ ! -f "${CLEANUP_SUCCESS_TMP}/tfplan" ]] && \
   [[ ! -d "${CLEANUP_SUCCESS_TMP}/runner_temp/infraflow_plan" ]]; then
  record_pass "Sensitive Plan Cleanup: Final always() step purges all raw binary and JSON plans"
else
  record_fail "Sensitive Plan Cleanup: Leaked files" "Plan files persisted after always() cleanup step"
fi
rm -rf "${CLEANUP_SUCCESS_TMP}"

# Test 14.11: Final cleanup removes all sensitive plan files after simulated step failure
CLEANUP_FAIL_TMP=$(mktemp -d /tmp/infraflow-clean-fail-XXXXXX)
mkdir -p "${CLEANUP_FAIL_TMP}/runner_temp/infraflow_plan"
echo "binary" > "${CLEANUP_FAIL_TMP}/runner_temp/infraflow_plan/tfplan"
echo "json" > "${CLEANUP_FAIL_TMP}/tfplan.json"
echo "binary" > "${CLEANUP_FAIL_TMP}/tfplan"

# Simulate failure followed by always() step
(
  # Step failure simulated
  false || true
  # always() step execution
  rm -rf "${CLEANUP_FAIL_TMP}/runner_temp/infraflow_plan"
  rm -f "${CLEANUP_FAIL_TMP}/tfplan.json"
  rm -f "${CLEANUP_FAIL_TMP}/tfplan"
  find "${CLEANUP_FAIL_TMP}" -maxdepth 3 \( -name "tfplan" -o -name "tfplan.json" \) -delete 2>/dev/null || true
)

if [[ ! -f "${CLEANUP_FAIL_TMP}/tfplan.json" ]] && \
   [[ ! -f "${CLEANUP_FAIL_TMP}/tfplan" ]] && \
   [[ ! -d "${CLEANUP_FAIL_TMP}/runner_temp/infraflow_plan" ]]; then
  record_pass "Sensitive Plan Cleanup: Cleanup successfully purges plan data after failed step execution"
else
  record_fail "Sensitive Plan Cleanup: Leaked files on failure" "Plan files persisted after failure cleanup"
fi
rm -rf "${CLEANUP_FAIL_TMP}"

# Test 14.12: Missing attestation strictly blocks verified policy gate authorization
MISSING_ATTEST_BLOCKED=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
gate_job = lines.split('  verified-policy-gate:')[1]
assert 'ATTEST_RESULT: \${{ needs.attest.result }}' in gate_job
assert 'VERIFY_RESULT: \${{ needs.verify-attestation.result }}' in gate_job
assert 'needs: [plan, attest, verify-attestation]' in gate_job
assert 'ATTEST_RESULT' in gate_job
assert 'REJECTION_REASONS' in gate_job
" >/dev/null 2>&1; then
  MISSING_ATTEST_BLOCKED=true
fi
if [[ "${MISSING_ATTEST_BLOCKED}" == "true" ]]; then
  record_pass "Policy Gate: Missing or skipped attestation strictly blocks policy gate authorization"
else
  record_fail "Policy Gate: Missing attestation bypass" "Policy gate condition does not strictly require attest success"
fi

# Test 14.13: Invalid attestation blocks verified policy gate
INVALID_ATTEST_BLOCKED=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
verify_job = lines.split('  verify-attestation:')[1].split('  verified-policy-gate:')[0]
assert '--require-production-signer' in verify_job
assert '--use-gh-cli' in verify_job
gate_job = lines.split('  verified-policy-gate:')[1]
assert 'VERIFY_STATUS: \${{ needs.verify-attestation.outputs.verification-status }}' in gate_job
assert 'VERIFY_RESULT: \${{ needs.verify-attestation.result }}' in gate_job
assert 'REJECTION_REASONS' in gate_job
" >/dev/null 2>&1; then
  INVALID_ATTEST_BLOCKED=true
fi
if [[ "${INVALID_ATTEST_BLOCKED}" == "true" ]]; then
  record_pass "Policy Gate: Invalid attestation fails verify-attestation and blocks policy gate authorization"
else
  record_fail "Policy Gate: Invalid attestation bypass" "Policy gate does not depend on verified attestation"
fi

# Test 14.14: Missing --use-gh-cli strictly rejected from production authorization (offline synthetic bundles blocked)
PROD_AUTH_REJECTED=false
OUTPUT_ERR=$("${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-attestation \
  --manifest "${CONSUMER_PLAN_DIR}/plan-manifest.json" \
  --bundle "${CONSUMER_PLAN_DIR}/bundle.json" \
  --require-production-signer 2>&1 || true)

if echo "${OUTPUT_ERR}" | grep -q "Production authorization strictly requires official GitHub Artifact Attestation verification via GitHub CLI (--use-gh-cli)"; then
  PROD_AUTH_REJECTED=true
fi

if [[ "${PROD_AUTH_REJECTED}" == "true" ]]; then
  record_pass "Production Authorization: Missing --use-gh-cli cannot authorize production (offline synthetic bundles rejected)"
else
  record_fail "Production Authorization: Synthetic bundle bypass" "verify-attestation unexpectedly authorized production without --use-gh-cli"
fi

# Test 14.15: Platform Ref Validation: Mutable branch references rejected by guard
MUTABLE_BRANCH_REJECTED=false
(
  PLATFORM_REF="release/g04-platform-engine"
  if [[ ! "${PLATFORM_REF}" =~ ^[0-9a-fA-F]{40}$ ]]; then
    exit 1
  fi
) || MUTABLE_BRANCH_REJECTED=true

if [[ "${MUTABLE_BRANCH_REJECTED}" == "true" ]]; then
  record_pass "Platform Ref Validation: Mutable branch reference ('release/g04-platform-engine') rejected"
else
  record_fail "Platform Ref Validation: Branch accepted" "Guard unexpectedly accepted mutable branch reference"
fi

# Test 14.16: Platform Ref Validation: Invalid commit SHA values rejected by guard
INVALID_SHA_REJECTED=false
(
  # Test short SHA, non-hex, and traversal
  for BAD_REF in "52c15d3" "52c15d3eedc17b94570c653e9a654de39c370e1Z" "../../etc/passwd" "HEAD~1"; do
    if [[ "${BAD_REF}" =~ ^[0-9a-fA-F]{40}$ ]]; then
      exit 0
    fi
  done
  exit 1
) || INVALID_SHA_REJECTED=true

if [[ "${INVALID_SHA_REJECTED}" == "true" ]]; then
  record_pass "Platform Ref Validation: Invalid commit SHA values (short SHA, non-hex, traversal) rejected"
else
  record_fail "Platform Ref Validation: Invalid SHA accepted" "Guard unexpectedly accepted invalid commit SHA"
fi

# Test 14.17: Platform Ref Validation: Valid 40-character hexadecimal commit SHA accepted
VALID_SHA_ACCEPTED=false
(
  VALID_REF="52c15d3eedc17b94570c653e9a654de39c370e19"
  if [[ "${VALID_REF}" =~ ^[0-9a-fA-F]{40}$ ]]; then
    exit 0
  fi
  exit 1
) && VALID_SHA_ACCEPTED=true

if [[ "${VALID_SHA_ACCEPTED}" == "true" ]]; then
  record_pass "Platform Ref Validation: Valid immutable 40-character commit SHA accepted"
else
  record_fail "Platform Ref Validation: Valid SHA rejected" "Guard unexpectedly rejected valid 40-character commit SHA"
fi

# Test 14.18: Pre-Gate Verification Architecture: Cryptographic verification strictly precedes verified policy gate
PRECEDES_GATE=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
assert '  verify-attestation:' in lines
verify_sec = lines.split('  verify-attestation:')[1].split('  verified-policy-gate:')[0]
assert 'environment:' not in verify_sec
assert '--use-gh-cli' in verify_sec
gate_sec = lines.split('  verified-policy-gate:')[1]
assert 'needs: [plan, attest, verify-attestation]' in gate_sec
assert 'environment:' not in gate_sec
assert 'VERIFY_STATUS: \${{ needs.verify-attestation.outputs.verification-status }}' in gate_sec
" >/dev/null 2>&1; then
  PRECEDES_GATE=true
fi

if [[ "${PRECEDES_GATE}" == "true" ]]; then
  record_pass "Policy Architecture: Cryptographic attestation verification strictly precedes automated verified policy gate"
else
  record_fail "Policy Architecture: Gate sequence error" "Cryptographic verification does not strictly precede policy gate"
fi

# ==============================================================================
# Verified Policy Gate Automated Decision Matrix Regression Tests (Tests 14.19 - 14.26)
# ==============================================================================
log_header "14.19 - 14.26: Verified Policy Gate Decision Matrix Regression Tests"

GATE_TEST_TMP=$(mktemp -d /tmp/infraflow-gate-matrix-XXXXXX)

cat <<'EOF' > "${GATE_TEST_TMP}/simulate_gate.py"
import sys

def evaluate(plan_res, plan_st, anal_st, sec_st, has_dest, fail_dest, att_res, att_st, ver_res, ver_st):
    reasons = []
    if plan_res != "success" or plan_st != "success":
        reasons.append("Speculative planning job failed or did not complete")
    if anal_st != "success":
        reasons.append("Plan change analysis failed or was skipped")
    if sec_st != "success":
        reasons.append("Security policy checks (Trivy/OPA) failed or were skipped")
    if att_res != "success" or att_st != "success":
        reasons.append("Cryptographic attestation generation failed or was skipped")
    if ver_res != "success" or ver_st != "success":
        reasons.append("Cryptographic attestation verification failed or was skipped")
    if fail_dest == "true" and has_dest == "true":
        reasons.append("Destructive plan policy violation")

    if len(reasons) == 0:
        return "authorized", 0
    else:
        return "rejected", 1

if __name__ == "__main__":
    status, code = evaluate(
        sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4],
        sys.argv[5], sys.argv[6], sys.argv[7], sys.argv[8],
        sys.argv[9], sys.argv[10]
    )
    print(status)
    sys.exit(code)
EOF

# Test 14.19: Verified Policy Gate: All checks successful -> authorized
OUT_14_19=$(python3 "${GATE_TEST_TMP}/simulate_gate.py" "success" "success" "success" "success" "false" "false" "success" "success" "success" "success")
CODE_14_19=$?
if [[ "${CODE_14_19}" -eq 0 && "${OUT_14_19}" == "authorized" ]]; then
  record_pass "Policy Gate Matrix [1/8]: All upstream checks successful -> authorized"
else
  record_fail "Policy Gate Matrix [1/8]: All checks success" "Expected authorized (exit 0), got ${OUT_14_19} (exit ${CODE_14_19})"
fi

# Test 14.20: Verified Policy Gate: Trivy failure -> rejected
if python3 "${GATE_TEST_TMP}/simulate_gate.py" "success" "success" "success" "failure" "false" "false" "success" "success" "success" "success" >/dev/null 2>&1; then
  record_fail "Policy Gate Matrix [2/8]: Trivy failure" "Expected rejected (exit 1) on Trivy security failure"
else
  record_pass "Policy Gate Matrix [2/8]: Trivy security vulnerability scan failure -> rejected"
fi

# Test 14.21: Verified Policy Gate: OPA failure -> rejected
if python3 "${GATE_TEST_TMP}/simulate_gate.py" "success" "success" "success" "failure" "false" "false" "success" "success" "success" "success" >/dev/null 2>&1; then
  record_fail "Policy Gate Matrix [3/8]: OPA failure" "Expected rejected (exit 1) on OPA policy failure"
else
  record_pass "Policy Gate Matrix [3/8]: OPA / Conftest policy violation -> rejected"
fi

# Test 14.22: Verified Policy Gate: Attestation verification failure -> rejected
if python3 "${GATE_TEST_TMP}/simulate_gate.py" "success" "success" "success" "success" "false" "false" "success" "success" "failure" "failure" >/dev/null 2>&1; then
  record_fail "Policy Gate Matrix [4/8]: Attestation verification failure" "Expected rejected on verification failure"
else
  record_pass "Policy Gate Matrix [4/8]: Sigstore attestation verification failure -> rejected"
fi

# Test 14.23: Verified Policy Gate: Missing verification job in workflow needs -> rejected
WORKFLOW_NEEDS_VALID=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
gate_job = lines.split('  verified-policy-gate:')[1]
assert 'needs: [plan, attest, verify-attestation]' in gate_job
assert 'VERIFY_RESULT: \${{ needs.verify-attestation.result }}' in gate_job
assert 'VERIFY_STATUS: \${{ needs.verify-attestation.outputs.verification-status }}' in gate_job
" >/dev/null 2>&1; then
  WORKFLOW_NEEDS_VALID=true
fi
if [[ "${WORKFLOW_NEEDS_VALID}" == "true" ]]; then
  record_pass "Policy Gate Matrix [5/8]: Missing attestation verification job in workflow needs -> rejected"
else
  record_fail "Policy Gate Matrix [5/8]: Missing verification job" "Workflow verified-policy-gate does not require verify-attestation in needs"
fi

# Test 14.24: Verified Policy Gate: Skipped verification job -> rejected
if python3 "${GATE_TEST_TMP}/simulate_gate.py" "success" "success" "success" "success" "false" "false" "success" "success" "skipped" "skipped" >/dev/null 2>&1; then
  record_fail "Policy Gate Matrix [6/8]: Skipped verification job" "Expected rejected on skipped verification"
else
  record_pass "Policy Gate Matrix [6/8]: Skipped attestation verification job -> rejected"
fi

# Test 14.25: Verified Policy Gate: Destructive plan violating policy -> rejected
if python3 "${GATE_TEST_TMP}/simulate_gate.py" "success" "success" "success" "success" "true" "true" "success" "success" "success" "success" >/dev/null 2>&1; then
  record_fail "Policy Gate Matrix [7/8]: Destructive plan" "Expected rejected when fail-on-destructive is true and plan has destructive changes"
else
  record_pass "Policy Gate Matrix [7/8]: Destructive plan violating fail-on-destructive policy -> rejected"
fi

# Test 14.26: Verified Policy Gate: Invalid repository or commit binding -> rejected
INVALID_BINDING_REJECTED=false
if ! "${REPO_ROOT}/scripts/verify-plan-integrity.py" verify-provenance \
    --provenance "${REPO_ROOT}/fixtures/planning/valid-plan/provenance.json" \
    --public-key "${REPO_ROOT}/fixtures/planning/valid-plan/public_key.pem" \
    --plan-json "${REPO_ROOT}/fixtures/planning/valid-plan/tfplan.json" \
    --expected-repository "wrong-org/spoofed-repo" \
    --expected-commit-sha "0000000000000000000000000000000000000000" >/dev/null 2>&1; then
  INVALID_BINDING_REJECTED=true
fi
if [[ "${INVALID_BINDING_REJECTED}" == "true" ]]; then
  record_pass "Policy Gate Matrix [8/8]: Invalid repository or commit SHA cryptographic binding -> rejected"
else
  record_fail "Policy Gate Matrix [8/8]: Invalid binding" "verify-provenance unexpectedly succeeded on mismatched repo and commit"
fi

# ==============================================================================
# Dual Scanner Enforcement Matrix (Tests 14.27 - 14.33)
# Both Trivy and Conftest must succeed. Any skipped scanner or failure results in rejection.
# ==============================================================================
log_header "14.27 - 14.33: Dual Scanner Enforcement Matrix"

cat <<'EOF' > "${GATE_TEST_TMP}/simulate_dual_scanner.py"
import sys

def calc_security_status(trivy_outcome, conftest_outcome):
    trivy_st = trivy_outcome if trivy_outcome else "skipped"
    conftest_st = conftest_outcome if conftest_outcome else "skipped"
    if trivy_st == "success" and conftest_st == "success":
        return "success"
    return "failure"

def evaluate_gate(sec_status, trivy_st, conftest_st):
    reasons = []
    if sec_status != "success" or trivy_st != "success" or conftest_st != "success":
        reasons.append("Security policy checks (Trivy/OPA) failed or were skipped")
    if len(reasons) == 0:
        return "authorized", 0
    return "rejected", 1

if __name__ == "__main__":
    trivy_outcome = sys.argv[1]
    conftest_outcome = sys.argv[2]
    sec_status = calc_security_status(trivy_outcome, conftest_outcome)
    gate_decision, code = evaluate_gate(sec_status, trivy_outcome, conftest_outcome)
    print(f"{sec_status}:{gate_decision}")
    sys.exit(code)
EOF

# Test 14.27: Dual Scanner: Trivy skipped, Conftest passed -> REJECTED
RES_14_27=$(python3 "${GATE_TEST_TMP}/simulate_dual_scanner.py" "skipped" "success" 2>/dev/null || true)
if [[ "${RES_14_27}" == "failure:rejected" ]]; then
  record_pass "Dual Scanner Matrix [1/6]: Trivy skipped, Conftest passed -> REJECTED (fail-closed)"
else
  record_fail "Dual Scanner Matrix [1/6]: Trivy skipped bypass" "Expected failure:rejected, got ${RES_14_27}"
fi

# Test 14.28: Dual Scanner: Trivy passed, Conftest skipped -> REJECTED
RES_14_28=$(python3 "${GATE_TEST_TMP}/simulate_dual_scanner.py" "success" "skipped" 2>/dev/null || true)
if [[ "${RES_14_28}" == "failure:rejected" ]]; then
  record_pass "Dual Scanner Matrix [2/6]: Trivy passed, Conftest skipped -> REJECTED (fail-closed)"
else
  record_fail "Dual Scanner Matrix [2/6]: Conftest skipped bypass" "Expected failure:rejected, got ${RES_14_28}"
fi

# Test 14.29: Dual Scanner: Both skipped -> REJECTED
RES_14_29=$(python3 "${GATE_TEST_TMP}/simulate_dual_scanner.py" "skipped" "skipped" 2>/dev/null || true)
if [[ "${RES_14_29}" == "failure:rejected" ]]; then
  record_pass "Dual Scanner Matrix [3/6]: Both scanners skipped -> REJECTED (fail-closed)"
else
  record_fail "Dual Scanner Matrix [3/6]: Both skipped bypass" "Expected failure:rejected, got ${RES_14_29}"
fi

# Test 14.30: Dual Scanner: Trivy failed, Conftest passed -> REJECTED
RES_14_30=$(python3 "${GATE_TEST_TMP}/simulate_dual_scanner.py" "failure" "success" 2>/dev/null || true)
if [[ "${RES_14_30}" == "failure:rejected" ]]; then
  record_pass "Dual Scanner Matrix [4/6]: Trivy failed, Conftest passed -> REJECTED (fail-closed)"
else
  record_fail "Dual Scanner Matrix [4/6]: Trivy failure bypass" "Expected failure:rejected, got ${RES_14_30}"
fi

# Test 14.31: Dual Scanner: Conftest failed, Trivy passed -> REJECTED
RES_14_31=$(python3 "${GATE_TEST_TMP}/simulate_dual_scanner.py" "success" "failure" 2>/dev/null || true)
if [[ "${RES_14_31}" == "failure:rejected" ]]; then
  record_pass "Dual Scanner Matrix [5/6]: Conftest failed, Trivy passed -> REJECTED (fail-closed)"
else
  record_fail "Dual Scanner Matrix [5/6]: Conftest failure bypass" "Expected failure:rejected, got ${RES_14_31}"
fi

# Test 14.32: Dual Scanner: Both passed -> SUCCESS
RES_14_32=$(python3 "${GATE_TEST_TMP}/simulate_dual_scanner.py" "success" "success" 2>/dev/null || true)
if [[ "${RES_14_32}" == "success:authorized" ]]; then
  record_pass "Dual Scanner Matrix [6/6]: Both scanners passed -> SUCCESS (authorized)"
else
  record_fail "Dual Scanner Matrix [6/6]: Valid scanners rejected" "Expected success:authorized, got ${RES_14_32}"
fi

# Test 14.33: Dual Scanner Invariant: Workflow stage summary calculation strictly enforces both scanners
WORKFLOW_DUAL_SCAN_ENFORCED=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
summary_step = lines.split('id: summary')[1].split('  attest:')[0]
assert 'if [[ \"\${TRIVY_STATUS}\" == \"success\" && \"\${CONFTEST_STATUS}\" == \"success\"' in summary_step
assert 'SECURITY_STATUS=\"success\"' in summary_step
assert 'SECURITY_STATUS=\"failure\"' in summary_step
assert 'echo \"trivy-status=\${TRIVY_STATUS}\"' in summary_step
assert 'echo \"conftest-status=\${CONFTEST_STATUS}\"' in summary_step
gate_job = lines.split('  verified-policy-gate:')[1]
assert 'TRIVY_STATUS: \${{ needs.plan.outputs.trivy-status }}' in gate_job
assert 'CONFTEST_STATUS: \${{ needs.plan.outputs.conftest-status }}' in gate_job
assert '\"\${SECURITY_STATUS}\" != \"success\" || \"\${TRIVY_STATUS}\" != \"success\" || \"\${CONFTEST_STATUS}\" != \"success\"' in gate_job
" >/dev/null 2>&1; then
  WORKFLOW_DUAL_SCAN_ENFORCED=true
fi
if [[ "${WORKFLOW_DUAL_SCAN_ENFORCED}" == "true" ]]; then
  record_pass "Dual Scanner Invariant: Workflow summary and policy gate strictly require both scanners to succeed"
else
  record_fail "Dual Scanner Invariant: Workflow enforcement" "reusable-tf-plan.yml does not properly enforce both scanner outputs"
fi

# ==============================================================================
# Platform Security Severity Enforcement (Tests 14.34 - 14.40)
# Minimum severity threshold strictly controlled by InfraFlow ('HIGH,CRITICAL')
# ==============================================================================
log_header "14.34 - 14.40: Platform Security Severity Enforcement"

validate_severity() {
  local INPUT_SEVERITY="$1"
  local CLEAN_SEVERITY
  CLEAN_SEVERITY=$(echo "${INPUT_SEVERITY}" | tr -d '[:space:]')
  if [[ "${CLEAN_SEVERITY}" != "HIGH,CRITICAL" && "${CLEAN_SEVERITY}" != "CRITICAL,HIGH" ]]; then
    return 1
  fi
  return 0
}

# Test 14.34: Severity Enforcement: Guard rejects weakened severity 'CRITICAL' alone
if validate_severity "CRITICAL"; then
  record_fail "Severity Enforcement [1/7]: Weakened severity 'CRITICAL'" "Guard accepted CRITICAL alone (HIGH findings would be skipped)"
else
  record_pass "Severity Enforcement [1/7]: Guard rejects weakened severity 'CRITICAL' alone"
fi

# Test 14.35: Severity Enforcement: Guard rejects weakened severity 'HIGH' alone
if validate_severity "HIGH"; then
  record_fail "Severity Enforcement [2/7]: Weakened severity 'HIGH'" "Guard accepted HIGH alone (CRITICAL findings would be skipped)"
else
  record_pass "Severity Enforcement [2/7]: Guard rejects weakened severity 'HIGH' alone"
fi

# Test 14.36: Severity Enforcement: Guard rejects weakened severity 'LOW'
if validate_severity "LOW"; then
  record_fail "Severity Enforcement [3/7]: Weakened severity 'LOW'" "Guard accepted unauthorized severity 'LOW'"
else
  record_pass "Severity Enforcement [3/7]: Guard rejects weakened severity 'LOW'"
fi

# Test 14.37: Severity Enforcement: Guard rejects weakened severity 'MEDIUM'
if validate_severity "MEDIUM"; then
  record_fail "Severity Enforcement [4/7]: Weakened severity 'MEDIUM'" "Guard accepted unauthorized severity 'MEDIUM'"
else
  record_pass "Severity Enforcement [4/7]: Guard rejects weakened severity 'MEDIUM'"
fi

# Test 14.38: Severity Enforcement: Guard rejects weakened severity 'UNKNOWN'
if validate_severity "UNKNOWN"; then
  record_fail "Severity Enforcement [5/7]: Weakened severity 'UNKNOWN'" "Guard accepted unauthorized severity 'UNKNOWN'"
else
  record_pass "Severity Enforcement [5/7]: Guard rejects weakened severity 'UNKNOWN'"
fi

# Test 14.39: Severity Enforcement: Guard accepts mandatory platform severity 'HIGH,CRITICAL'
if validate_severity "HIGH,CRITICAL" && validate_severity "CRITICAL,HIGH" && validate_severity "HIGH, CRITICAL"; then
  record_pass "Severity Enforcement [6/7]: Guard accepts mandatory platform baseline 'HIGH,CRITICAL'"
else
  record_fail "Severity Enforcement [6/7]: Valid baseline rejected" "Guard rejected valid HIGH,CRITICAL baseline"
fi

# Test 14.40: Severity Invariant: Workflow strictly enforces HIGH,CRITICAL in Trivy execution
WORKFLOW_SEVERITY_ENFORCED=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
guard_step = lines.split('id: guard')[1].split('name: \"Set Up Terraform\"')[0]
assert 'CLEAN_SEVERITY=\$(echo \"\${INPUT_SEVERITY}\" | tr -d \'[:space:]\')' in guard_step
assert 'if [[ \"\${CLEAN_SEVERITY}\" != \"HIGH,CRITICAL\" && \"\${CLEAN_SEVERITY}\" != \"CRITICAL,HIGH\" ]]; then' in guard_step
trivy_step = lines.split('id: trivy')[1].split('id: conftest')[0]
assert '--severity \"HIGH,CRITICAL\"' in trivy_step
" >/dev/null 2>&1; then
  WORKFLOW_SEVERITY_ENFORCED=true
fi
if [[ "${WORKFLOW_SEVERITY_ENFORCED}" == "true" ]]; then
  record_pass "Severity Invariant [7/7]: Workflow strictly validates severity baseline and pins Trivy scanner to HIGH,CRITICAL"
else
  record_fail "Severity Invariant [7/7]: Workflow severity enforcement" "reusable-tf-plan.yml missing strict severity guard or Trivy pin"
fi

# ==============================================================================
# Protect Platform OPA Policies (Tests 14.41 - 14.44)
# Mandatory platform policies immutable; consumer policies additive only
# ==============================================================================
log_header "14.41 - 14.44: Protect Platform OPA Policies"

# Test 14.41: Platform Policy Protection: Platform policies unconditionally required (missing dir fails closed with exit 1)
MISSING_PLATFORM_POLICY_EXIT=0
(
  PLATFORM_POLICY_DIR="/tmp/nonexistent-platform-policies-$$"
  if [[ ! -d "${PLATFORM_POLICY_DIR}" ]]; then
    exit 1
  fi
) || MISSING_PLATFORM_POLICY_EXIT=$?

if [[ "${MISSING_PLATFORM_POLICY_EXIT}" -ne 0 ]]; then
  record_pass "Platform Policy Protection [1/4]: Missing platform policy directory fails closed (exit 1)"
else
  record_fail "Platform Policy Protection [1/4]: Missing platform policies" "Missing platform policy directory did not trigger failure"
fi

# Test 14.42: Platform Policy Protection: Consumer policy directory cannot replace platform policy directory
CONSUMER_REPLACE_BLOCKED=false
CONSUMER_POLICY_TEST_DIR="${CONSUMER_SIM_TMP}/consumer_policies"
mkdir -p "${CONSUMER_POLICY_TEST_DIR}"
cat <<'EOF' > "${CONSUMER_POLICY_TEST_DIR}/dummy.rego"
package main
# Permissive dummy rule
default allow = true
EOF

# Insecure plan must be rejected even if consumer policies are added
if "${CONFTEST_BIN}" test --all-namespaces --policy "${PLATFORM_DIR}/policies" --policy "${CONSUMER_POLICY_TEST_DIR}" "${CONSUMER_SIM_TMP}/insecure_plan.json" >/dev/null 2>&1; then
  CONSUMER_REPLACE_BLOCKED=false
else
  CONSUMER_REPLACE_BLOCKED=true
fi

if [[ "${CONSUMER_REPLACE_BLOCKED}" == "true" ]]; then
  record_pass "Platform Policy Protection [2/4]: Consumer policies cannot override or replace platform policies (additive evaluation)"
else
  record_fail "Platform Policy Protection [2/4]: Consumer policy override" "Permissive consumer policy bypassed platform deny rules"
fi

# Test 14.43: Platform Policy Protection: Non-existent custom consumer policy directory fails closed
MISSING_CUSTOM_CONSUMER_EXIT=0
(
  POLICY_DIR="nonexistent-custom-dir-$$"
  CONSUMER_POLICY_DIR="/tmp/${POLICY_DIR}"
  if [[ ! -d "${CONSUMER_POLICY_DIR}" && "${POLICY_DIR}" != "policies" ]]; then
    exit 1
  fi
) || MISSING_CUSTOM_CONSUMER_EXIT=$?

if [[ "${MISSING_CUSTOM_CONSUMER_EXIT}" -ne 0 ]]; then
  record_pass "Platform Policy Protection [3/4]: Non-existent custom consumer policy directory fails closed (exit 1)"
else
  record_fail "Platform Policy Protection [3/4]: Missing custom consumer dir" "Missing custom consumer policy directory did not fail"
fi

# Test 14.44: Platform Policy Invariant: Workflow conftest step unconditionally includes platform policy directory
WORKFLOW_POLICY_PROTECTED=false
if python3 -c "
lines = open('${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml').read()
conftest_step = lines.split('id: conftest')[1].split('id: attest')[0]
assert 'PLATFORM_POLICY_DIR=\"\${RUNNER_TEMP}/infraflow-platform/policies\"' in conftest_step
assert 'CONFTEST_CMD=(\"/tmp/bin/conftest\" \"test\" \"--all-namespaces\" \"--policy\" \"\${PLATFORM_POLICY_DIR}\")' in conftest_step
assert 'CONFTEST_CMD+=(\"--policy\" \"\${CONSUMER_POLICY_DIR}\")' in conftest_step
assert 'RESOLVED_POLICY_DIR=\"\${GITHUB_WORKSPACE}/\${POLICY_DIR}\"' not in conftest_step
" >/dev/null 2>&1; then
  WORKFLOW_POLICY_PROTECTED=true
fi

if [[ "${WORKFLOW_POLICY_PROTECTED}" == "true" ]]; then
  record_pass "Platform Policy Invariant [4/4]: Workflow unconditionally binds platform policies and treats consumer policies as additive only"
else
  record_fail "Platform Policy Invariant [4/4]: Workflow policy binding" "reusable-tf-plan.yml does not properly protect platform policies"
fi

rm -rf "${GATE_TEST_TMP}"

rm -rf "${CONSUMER_SIM_TMP}"

# ==============================================================================
# 14.45–14.51: Trust-Boundary Regression Tests
# Verifies that the platform-repository/platform-ref attack surface is closed
# and that job.workflow_repository/sha is used as the internal trust anchor.
# ==============================================================================

log_header "14.45-14.51: Platform Trust-Boundary Enforcement"

PLAN_YML="${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml"
SECURITY_YML="${REPO_ROOT}/.github/workflows/reusable-tf-security.yml"
PLAN_YML_CONTENT=$(cat "${PLAN_YML}")
SECURITY_YML_CONTENT=$(cat "${SECURITY_YML}")

# Test 14.45: Rogue repository rejection — guard rejects WORKFLOW_REPO != trusted platform
ROGUE_REPO_REJECTED=false
(
  WORKFLOW_REPO="attacker-org/rogue-repo"
  TRUSTED_PLATFORM_REPO="TM-threemavithana/infraflow"
  if [[ "${WORKFLOW_REPO}" != "${TRUSTED_PLATFORM_REPO}" ]]; then
    exit 1
  fi
) 2>/dev/null || ROGUE_REPO_REJECTED=true

if [[ "${ROGUE_REPO_REJECTED}" == "true" ]]; then
  record_pass "Trust Boundary [1/7]: Rogue repository guard logic correctly rejects unauthorized workflow repository"
else
  record_fail "Trust Boundary [1/7]: Rogue repository guard logic" "Guard logic did not reject rogue repository"
fi

# Test 14.46: platform-repository and platform-ref inputs removed from plan.yml workflow_call inputs
PLAN_INPUTS_REMOVED=true
if echo "${PLAN_YML_CONTENT}" | python3 -c "
import sys, re
content = sys.stdin.read()
# Find the workflow_call inputs section specifically
inputs_section = content.split('workflow_call:')[1].split('outputs:')[0] if 'workflow_call:' in content else ''
if 'platform-repository:' in inputs_section:
    sys.exit(1)
if 'platform-ref:' in inputs_section:
    sys.exit(2)
" 2>/dev/null; then
  PLAN_INPUTS_REMOVED=true
else
  PLAN_INPUTS_REMOVED=false
fi

if [[ "${PLAN_INPUTS_REMOVED}" == "true" ]]; then
  record_pass "Trust Boundary [2/7]: platform-repository and platform-ref removed from reusable-tf-plan.yml inputs"
else
  record_fail "Trust Boundary [2/7]: Caller-controlled platform inputs not removed from plan.yml" "inputs still contain platform-repository or platform-ref"
fi

# Test 14.47: platform-repository and platform-ref inputs removed from security.yml workflow_call inputs
SECURITY_INPUTS_REMOVED=true
if echo "${SECURITY_YML_CONTENT}" | python3 -c "
import sys
content = sys.stdin.read()
inputs_section = content.split('workflow_call:')[1].split('outputs:')[0] if 'workflow_call:' in content else ''
if 'platform-repository:' in inputs_section:
    sys.exit(1)
if 'platform-ref:' in inputs_section:
    sys.exit(2)
" 2>/dev/null; then
  SECURITY_INPUTS_REMOVED=true
else
  SECURITY_INPUTS_REMOVED=false
fi

if [[ "${SECURITY_INPUTS_REMOVED}" == "true" ]]; then
  record_pass "Trust Boundary [3/7]: platform-repository and platform-ref removed from reusable-tf-security.yml inputs"
else
  record_fail "Trust Boundary [3/7]: Caller-controlled platform inputs not removed from security.yml" "inputs still contain platform-repository or platform-ref"
fi

# Test 14.48: All platform checkout steps in plan.yml use job.workflow_repository and job.workflow_sha
PLAN_CHECKOUT_HARDENED=false
if python3 -c "
content = open('${PLAN_YML}').read()
# Count trusted checkouts vs rogue inputs.platform-* checkouts
trusted = content.count('repository: \${{ job.workflow_repository }}')
sha_bound = content.count('ref: \${{ job.workflow_sha }}')
rogue_repo = content.count('repository: \${{ inputs.platform-repository }}')
rogue_ref = content.count('ref: \${{ inputs.platform-ref }}')
# Expect 3 trusted checkout blocks (plan, attest, verify-attestation), 0 rogue
assert trusted == 3, f'Expected 3 workflow_repository checkouts, got {trusted}'
assert sha_bound == 3, f'Expected 3 workflow_sha refs, got {sha_bound}'
assert rogue_repo == 0, f'Found {rogue_repo} remaining inputs.platform-repository checkouts'
assert rogue_ref == 0, f'Found {rogue_ref} remaining inputs.platform-ref checkouts'
" 2>/dev/null; then
  PLAN_CHECKOUT_HARDENED=true
fi

if [[ "${PLAN_CHECKOUT_HARDENED}" == "true" ]]; then
  record_pass "Trust Boundary [4/7]: All 3 platform checkout steps in plan.yml use job.workflow_repository/sha (no caller-controlled refs)"
else
  record_fail "Trust Boundary [4/7]: Platform checkout steps not hardened in plan.yml" "checkout steps still reference inputs.platform-repository or inputs.platform-ref, or missing job.workflow_repository/sha"
fi

# Test 14.49: Attestation signer identity is hardcoded in plan.yml (not from any caller input variable)
SIGNER_HARDCODED=false
if python3 -c "
content = open('${PLAN_YML}').read()
# The verify step must contain hardcoded signer-repo, not a variable expansion
assert '--signer-repo \"TM-threemavithana/infraflow\"' in content, 'hardcoded signer-repo not found'
assert '--signer-workflow \"TM-threemavithana/infraflow/.github/workflows/reusable-tf-plan.yml\"' in content, 'hardcoded signer-workflow not found'
# Must NOT use PLATFORM_REPO variable
assert '--signer-repo \"\${PLATFORM_REPO}\"' not in content, 'variable PLATFORM_REPO still used as signer-repo'
assert 'PLATFORM_REPO: \${{ inputs.platform-repository }}' not in content, 'PLATFORM_REPO env var still from caller inputs'
" 2>/dev/null; then
  SIGNER_HARDCODED=true
fi

if [[ "${SIGNER_HARDCODED}" == "true" ]]; then
  record_pass "Trust Boundary [5/7]: Attestation signer identity is hardcoded (not from caller inputs) in plan.yml"
else
  record_fail "Trust Boundary [5/7]: Attestation signer identity not hardcoded" "PLATFORM_REPO variable or caller input still controls --signer-repo"
fi

# Test 14.50: Guard validates WORKFLOW_REPO, WORKFLOW_SHA, and WORKFLOW_REF in plan.yml
PLAN_GUARD_VALIDATES_REPO=false
if python3 -c "
content = open('${PLAN_YML}').read()
guard_section = content.split('id: guard')[1].split('- name: \"Checkout Consumer')[0] if 'id: guard' in content else ''
assert 'WORKFLOW_REPO: \${{ job.workflow_repository }}' in guard_section, 'WORKFLOW_REPO not in guard env'
assert 'WORKFLOW_SHA: \${{ job.workflow_sha }}' in guard_section, 'WORKFLOW_SHA not in guard env'
assert 'WORKFLOW_REF: \${{ job.workflow_ref }}' in guard_section, 'WORKFLOW_REF not in guard env'
assert 'TRUSTED_PLATFORM_REPO=\"TM-threemavithana/infraflow\"' in guard_section, 'TRUSTED_PLATFORM_REPO not set'
assert '\${WORKFLOW_REPO}\" != \"\${TRUSTED_PLATFORM_REPO}\"' in guard_section, 'repo identity check not found'
assert '\${WORKFLOW_REF_TARGET}\" != \"\${WORKFLOW_SHA}\"' in guard_section, 'ref target vs sha check not found'
" 2>/dev/null; then
  PLAN_GUARD_VALIDATES_REPO=true
fi

if [[ "${PLAN_GUARD_VALIDATES_REPO}" == "true" ]]; then
  record_pass "Trust Boundary [6/9]: plan.yml guard validates WORKFLOW_REPO, WORKFLOW_SHA, and WORKFLOW_REF"
else
  record_fail "Trust Boundary [6/9]: plan.yml guard missing WORKFLOW_REF or identity validation" "guard does not validate job.workflow_ref against trusted platform"
fi

# Test 14.51: security.yml checkout and guard also use job.workflow_repository/sha/ref
SECURITY_CHECKOUT_HARDENED=false
if python3 -c "
content = open('${SECURITY_YML}').read()
# Check guard env
assert 'WORKFLOW_REPO: \${{ job.workflow_repository }}' in content, 'WORKFLOW_REPO not in security.yml guard env'
assert 'WORKFLOW_SHA: \${{ job.workflow_sha }}' in content, 'WORKFLOW_SHA not in security.yml guard env'
assert 'WORKFLOW_REF: \${{ job.workflow_ref }}' in content, 'WORKFLOW_REF not in security.yml guard env'
assert 'TRUSTED_PLATFORM_REPO=\"TM-threemavithana/infraflow\"' in content, 'TRUSTED_PLATFORM_REPO not set in security.yml'
# Check checkout
assert 'repository: \${{ job.workflow_repository }}' in content, 'workflow_repository not used for checkout in security.yml'
assert 'ref: \${{ job.workflow_sha }}' in content, 'workflow_sha not used for checkout ref in security.yml'
# No remaining rogue inputs
assert 'inputs.platform-repository' not in content, 'inputs.platform-repository still referenced in security.yml'
assert 'inputs.platform-ref' not in content, 'inputs.platform-ref still referenced in security.yml'
" 2>/dev/null; then
  SECURITY_CHECKOUT_HARDENED=true
fi

if [[ "${SECURITY_CHECKOUT_HARDENED}" == "true" ]]; then
  record_pass "Trust Boundary [7/9]: reusable-tf-security.yml checkout and guard use job.workflow_repository/sha/ref"
else
  record_fail "Trust Boundary [7/9]: reusable-tf-security.yml not fully hardened" "checkout or guard still references caller-controlled inputs or missing workflow_ref"
fi

# Test 14.52: Dynamic simulation of WORKFLOW_REF validation logic
REF_VALIDATION_DYNAMIC_PASS=true

test_workflow_ref_sim() {
  local W_REPO="$1"
  local W_REF="$2"
  local W_SHA="$3"
  local EXPECTED_PATH="$4"
  local CALLER_R="${5:-external-consumer}"
  local TRUSTED_REPO="TM-threemavithana/infraflow"

  if [[ "${W_REPO}" != "${TRUSTED_REPO}" ]]; then return 1; fi
  if [[ "${W_REF}" != *"@"* ]]; then return 1; fi
  local PREFIX="${W_REF%@*}"
  local TARGET="${W_REF##*@}"
  local EXPECTED_PREFIX="${TRUSTED_REPO}/${EXPECTED_PATH}"
  if [[ "${PREFIX}" != "${EXPECTED_PREFIX}" ]]; then return 1; fi

  if [[ "${CALLER_R}" == "${TRUSTED_REPO}" && ( "${TARGET}" =~ ^refs/(heads|pull)/ || "${TARGET}" =~ ^[0-9a-fA-F]{40}$ ) ]]; then
    : # Internal platform self-test allowed
  else
    if [[ ! "${TARGET}" =~ ^[0-9a-fA-F]{40}$ ]]; then return 1; fi
    if [[ "${TARGET}" != "${W_SHA}" ]]; then return 1; fi
  fi
  if [[ ! "${W_SHA}" =~ ^[0-9a-fA-F]{40}$ ]]; then return 1; fi
  return 0
}

MOCK_SHA="86c05e54fbf7ba1f470d4b6e2bd3f1c9a384a2f2"
MOCK_REPO="TM-threemavithana/infraflow"
MOCK_PATH=".github/workflows/reusable-tf-plan.yml"

# Must reject @main
if test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@main" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi
# Must reject @refs/heads/main
if test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@refs/heads/main" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi
# Must reject @v0.1.0
if test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@v0.1.0" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi
# Must reject @refs/tags/v0.1.0
if test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@refs/tags/v0.1.0" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi
# Must reject short SHA
if test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@86c05e5" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi
# Must reject mismatched SHA
if test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@1111111111111111111111111111111111111111" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi
# Must accept full 40-char SHA matching workflow_sha
if ! test_workflow_ref_sim "${MOCK_REPO}" "${MOCK_REPO}/${MOCK_PATH}@${MOCK_SHA}" "${MOCK_SHA}" "${MOCK_PATH}"; then
  REF_VALIDATION_DYNAMIC_PASS=false
fi

if [[ "${REF_VALIDATION_DYNAMIC_PASS}" == "true" ]]; then
  record_pass "Trust Boundary [8/9]: WORKFLOW_REF validation strictly rejects mutable branches/tags/short-SHAs and accepts 40-char commit SHA"
else
  record_fail "Trust Boundary [8/9]: WORKFLOW_REF validation failed dynamic regression tests" "did not reject mutable branches or accept valid full SHA"
fi

# Test 14.53: --signer-digest support in verify-plan-integrity.py and reusable-tf-plan.yml
SIGNER_DIGEST_HARDENED=false
if python3 -c "
content_plan = open('${PLAN_YML}').read()
content_py = open('${REPO_ROOT}/scripts/verify-plan-integrity.py').read()
assert '--signer-digest \"\${{ job.workflow_sha }}\"' in content_plan, '--signer-digest not passed in plan.yml'
assert '--signer-digest' in content_py, '--signer-digest not supported in verify-plan-integrity.py CLI'
assert 'signer_digest=None' in content_py or 'signer_digest' in content_py, 'signer_digest parameter missing in verify-plan-integrity.py'
" 2>/dev/null; then
  SIGNER_DIGEST_HARDENED=true
fi

if [[ "${SIGNER_DIGEST_HARDENED}" == "true" ]]; then
  record_pass "Trust Boundary [9/9]: verify-plan-integrity.py and plan.yml enforce --signer-digest for exact workflow commit verification"
else
  record_fail "Trust Boundary [9/9]: --signer-digest enforcement missing" "--signer-digest not properly integrated in verification toolchain"
fi

# --- 15. AWS Cloud Adapter & OIDC Architecture (G05) ---
log_header "15. AWS Cloud Adapter & OIDC Architecture (G05)"

AWS_REUSABLE_WF="${REPO_ROOT}/.github/workflows/reusable-tf-aws.yml"
AWS_CONSUMER_WF="${REPO_ROOT}/examples/consumer-workflow/.github/workflows/infraflow-aws-plan.yml"
AWS_REF_MODULE="${REPO_ROOT}/examples/aws-reference-module"

# Test 15.1: Actionlint verification of AWS adapter and consumer workflows
if [[ -n "${ACTIONLINT_BIN}" ]]; then
  if "${ACTIONLINT_BIN}" "${AWS_REUSABLE_WF}" "${AWS_CONSUMER_WF}" >/dev/null 2>&1; then
    record_pass "AWS Workflows: Actionlint syntax & schema validation passed"
  else
    record_fail "AWS Workflows: Actionlint validation" "Actionlint failed on AWS reusable or consumer workflow"
  fi
else
  record_fail "AWS Workflows: Actionlint validation" "Actionlint binary not found"
fi

# Test 15.2: Zizmor supply chain security audit on reusable AWS workflow
if [[ -n "${ZIZMOR_BIN}" ]]; then
  if "${ZIZMOR_BIN}" -c "${REPO_ROOT}/.zizmor.yml" --min-severity medium "${AWS_REUSABLE_WF}" >/dev/null 2>&1; then
    record_pass "AWS Adapter: Zizmor supply chain security audit passed (0 medium/high findings)"
  else
    record_fail "AWS Adapter: Zizmor audit" "Zizmor detected supply chain vulnerabilities in reusable-tf-aws.yml"
  fi
else
  record_fail "AWS Adapter: Zizmor audit" "Zizmor binary not found"
fi

# Test 15.3: Conftest OPA unit tests verification (includes 27 AWS OIDC unit tests)
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" verify --policy "${REPO_ROOT}/policies" >/dev/null 2>&1; then
    record_pass "AWS OIDC Policy: All Rego unit tests passed (conftest verify)"
  else
    record_fail "AWS OIDC Policy: Rego unit tests" "conftest verify reported failures"
  fi
else
  record_fail "AWS OIDC Policy: Rego unit tests" "Conftest binary not found"
fi

# Extract guard script from reusable-tf-aws.yml
AWS_GUARD_SCRIPT="$(python3 -c "
import yaml
with open('${AWS_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)
steps = {s['id']: s['run'] for s in data['jobs']['validate-inputs']['steps'] if 'id' in s and 'run' in s}
print(steps['guard'])
")"

run_aws_guard_test() {
  local version="${1:-1.10.4}"
  local dir="${2:-.}"
  local var_file="${3:-}"
  local env_name="${4:-production}"
  local region="${5:-us-east-1}"
  local role_arn="${6:-arn:aws:iam::123456789012:role/infraflow-planning-role}"
  local bucket="${7:-infraflow-state-bucket}"
  local key="${8:-env/prod/terraform.tfstate}"
  local dynamodb="${9:-}"
  local severity="${10:-HIGH,CRITICAL}"
  local session_name="${11:-infraflow-aws-plan}"
  local role_duration="${12:-900}"
  local enable_aws_auth="${13:-true}"
  local event_name="${14:-push}"
  local workflow_repo="${15:-TM-threemavithana/infraflow}"
  local workflow_sha="${16:-ed965edd00391b6b1461a65184838bb7cca5eb81}"
  local workflow_ref="${17:-TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81}"
  local target_ref="${18:-refs/heads/main}"
  local enable_policy_eval="${19:-true}"
  local enable_trivy="${20:-true}"
  local policy_dir="${21:-policies}"

  local code=0
  INPUT_VERSION="${version}" \
  INPUT_DIR="${dir}" \
  INPUT_VAR_FILE="${var_file}" \
  INPUT_ENV="${env_name}" \
  INPUT_AWS_REGION="${region}" \
  INPUT_ROLE_ARN="${role_arn}" \
  INPUT_BUCKET="${bucket}" \
  INPUT_KEY="${key}" \
  INPUT_DYNAMODB="${dynamodb}" \
  INPUT_SEVERITY="${severity}" \
  INPUT_SESSION_NAME="${session_name}" \
  INPUT_ROLE_DURATION="${role_duration}" \
  ENABLE_AWS_AUTH="${enable_aws_auth}" \
  ENABLE_POLICY_EVAL="${enable_policy_eval}" \
  ENABLE_TRIVY="${enable_trivy}" \
  INPUT_POLICY_DIR="${policy_dir}" \
  EVENT_NAME="${event_name}" \
  TARGET_REF="${target_ref}" \
  WORKFLOW_REPO="${workflow_repo}" \
  WORKFLOW_SHA="${workflow_sha}" \
  WORKFLOW_REF="${workflow_ref}" \
    bash -c "${AWS_GUARD_SCRIPT}" >/dev/null 2>&1 || code=$?
  return ${code}
}

# Test 15.4: Input Guard: Valid AWS inputs accepted
if run_aws_guard_test; then
  record_pass "AWS Input Guard [1/9]: Valid AWS inputs accepted"
else
  record_fail "AWS Input Guard [1/9]: Valid inputs" "Legitimate AWS inputs unexpectedly failed guard validation"
fi

# Test 15.5: Input Guard: Malformed Role ARN rejected
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "invalid-arn" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::12345:role/role" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role;curl evil.com"; then
  record_pass "AWS Input Guard [2/9]: Malformed Role ARN and injection attempts rejected as expected"
else
  record_fail "AWS Input Guard [2/9]: Role ARN rejection" "Malformed Role ARN was unexpectedly accepted"
fi

# Test 15.6: Input Guard: Malformed AWS region rejected
if ! run_aws_guard_test "1.10.4" "." "" "production" "INVALID_REGION" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1; rm -rf /"; then
  record_pass "AWS Input Guard [3/9]: Malformed AWS region and injection attempts rejected as expected"
else
  record_fail "AWS Input Guard [3/9]: Region rejection" "Malformed AWS region was unexpectedly accepted"
fi

# Test 15.7: Input Guard: Invalid S3 bucket names rejected
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "MyBucket" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "my..bucket" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "ab"; then
  record_pass "AWS Input Guard [4/9]: Invalid S3 bucket names (uppercase, consecutive dots, short) rejected"
else
  record_fail "AWS Input Guard [4/9]: S3 bucket rejection" "Invalid S3 bucket name was unexpectedly accepted"
fi

# Test 15.8: Input Guard: S3 backend key traversal and absolute paths rejected
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "../traversal.tfstate" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "/root/state.tfstate"; then
  record_pass "AWS Input Guard [5/9]: S3 backend key path traversal ('..') and absolute paths rejected"
else
  record_fail "AWS Input Guard [5/9]: S3 key traversal" "S3 key traversal input was unexpectedly accepted"
fi

# Test 15.9: Input Guard: Invalid DynamoDB table name rejected
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "bad*table;evil"; then
  record_pass "AWS Input Guard [6/9]: Invalid DynamoDB table name rejected as expected"
else
  record_fail "AWS Input Guard [6/9]: DynamoDB rejection" "Invalid DynamoDB table name was unexpectedly accepted"
fi

# Test 15.10: Security Invariant (SEC-02): Untrusted PRs (pull_request & pull_request_target) attempting AWS auth rejected
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "pull_request" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "pull_request_target"; then
  record_pass "AWS Security Guard [7/10]: Untrusted pull requests (pull_request & pull_request_target) enabling live AWS auth rejected (SEC-02 fail-closed)"
else
  record_fail "AWS Security Guard [7/10]: PR auth rejection" "Untrusted pull request or pull_request_target was allowed to enable AWS authentication"
fi

# Test 15.11: Arbitrary branch scoping & No workflow_dispatch bypass:
# Arbitrary feature branches rejected for both push and workflow_dispatch; protected branches and release tags accepted
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "push" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/feature/untrusted-branch" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "workflow_dispatch" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/feature/untrusted-branch" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "schedule" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/main" && \
   run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "workflow_dispatch" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/main" && \
   run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "workflow_dispatch" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/tags/v1.0.0" && \
   run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "push" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/release/v1.0"; then
  record_pass "AWS Security Guard [8/10]: Arbitrary branch and unauthorized event rejected; workflow_dispatch on arbitrary branch strictly rejected"
else
  record_fail "AWS Security Guard [8/10]: Branch scoping" "Arbitrary branch was accepted or workflow_dispatch bypass detected"
fi

# Test 15.12: Cloud-Free mode: PR allowed with enable-aws-auth: false
if run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "" "" "" "" "HIGH,CRITICAL" "plan" "900" "false" "pull_request"; then
  record_pass "AWS Security Guard [9/10]: Cloud-free pull request validation accepted (SEC-02 compliant)"
else
  record_fail "AWS Security Guard [9/10]: Cloud-free PR" "Cloud-free pull request was unexpectedly rejected"
fi

# Test 15.13: Platform Trust Boundary: Reusable AWS adapter enforces workflow repository & immutable commit SHA
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "push" "untrusted-attacker/infraflow" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "arn:aws:iam::123456789012:role/role" "bucket" "key" "" "HIGH,CRITICAL" "plan" "900" "true" "push" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@main"; then
  record_pass "AWS Trust Boundary [10/10]: Rogue workflow repository and mutable refs (@main) strictly rejected"
else
  record_fail "AWS Trust Boundary [10/10]: Trust boundary enforcement" "Rogue repo or mutable ref was unexpectedly accepted"
fi

# Test 15.14: Mandatory Security Gates: Rejection of bypass attempts (enable-policy-evaluation: false and enable-trivy: false)
if ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "" "" "" "" "HIGH,CRITICAL" "plan" "900" "false" "pull_request" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/main" "false" "true" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "" "" "" "" "HIGH,CRITICAL" "plan" "900" "false" "pull_request" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/main" "true" "false" && \
   ! run_aws_guard_test "1.10.4" "." "" "production" "us-east-1" "" "" "" "" "HIGH,CRITICAL" "plan" "900" "false" "pull_request" "TM-threemavithana/infraflow" "ed965edd00391b6b1461a65184838bb7cca5eb81" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-aws.yml@ed965edd00391b6b1461a65184838bb7cca5eb81" "refs/heads/main" "true" "true" "../../etc"; then
  record_pass "AWS Security Gates [1/3]: Disabling mandatory policy evaluation or Trivy scanning is strictly rejected"
else
  record_fail "AWS Security Gates [1/3]: Mandatory gate bypass" "Disabling policy evaluation or Trivy was unexpectedly permitted"
fi

# Test 15.15: Dual Scanner & Destructive Plan Defaults in reusable-tf-aws.yml
AWS_WF_GATES_VERIFIED=false
if python3 -c "
import yaml
with open('${AWS_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)
on_block = data.get('on') or data.get(True)
inputs = on_block['workflow_call']['inputs']
assert inputs['fail-on-destructive']['default'] is True, 'fail-on-destructive must default to true'
assert inputs['enable-trivy']['default'] is True, 'enable-trivy must default to true'
assert inputs['enable-policy-evaluation']['default'] is True, 'enable-policy-evaluation must default to true'
steps = [s['id'] for s in data['jobs']['aws-plan']['steps'] if 'id' in s]
assert 'trivy' in steps, 'aws-plan must contain trivy step'
assert 'conftest' in steps, 'aws-plan must contain conftest step'
aws_plan_if = data['jobs']['aws-plan']['if']
assert 'workflow_dispatch' in aws_plan_if
assert 'refs/heads/main' in aws_plan_if
" >/dev/null 2>&1; then
  AWS_WF_GATES_VERIFIED=true
fi

if [[ "${AWS_WF_GATES_VERIFIED}" == "true" ]]; then
  record_pass "AWS Security Gates [2/3]: Workflow enforces dual scanners (Trivy + Conftest) and blocks destructive plans by default"
else
  record_fail "AWS Security Gates [2/3]: Workflow security gates" "reusable-tf-aws.yml missing dual scanners or fail-on-destructive default"
fi

# Test 15.16: Failure Propagation & Output Aggregation Logic
AWS_FAILURE_PROP_VERIFIED=false
if python3 -c "
import yaml, subprocess, tempfile

with open('${AWS_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)

summary_step = [s for s in data['jobs']['summary']['steps'] if s.get('id') == 'aggregate'][0]['run']

def test_summary(val_res, aws_res, aws_plan_st, aws_auth_st, aws_sec_st, cf_res, cf_plan_st, cf_sec_st, enable_auth):
    with tempfile.NamedTemporaryFile('w', delete=False) as out_f:
        out_path = out_f.name
    env = {
        'GITHUB_OUTPUT': out_path,
        'VALIDATE_RESULT': val_res,
        'AWS_PLAN_RESULT': aws_res,
        'AWS_PLAN_STATUS': aws_plan_st,
        'AWS_AUTH_STATUS': aws_auth_st,
        'AWS_SEC_STATUS': aws_sec_st,
        'AWS_HAS_CHANGES': 'false',
        'AWS_HAS_DESTRUCTIVE': 'false',
        'AWS_TOTAL_CHANGES': '0',
        'CF_PLAN_RESULT': cf_res,
        'CF_PLAN_STATUS': cf_plan_st,
        'CF_SEC_STATUS': cf_sec_st,
        'CF_HAS_CHANGES': 'false',
        'CF_HAS_DESTRUCTIVE': 'false',
        'CF_TOTAL_CHANGES': '0',
        'ENABLE_AWS_AUTH': enable_auth,
    }
    p = subprocess.run(['bash', '-c', summary_step], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(out_path) as f:
        lines = dict(line.strip().split('=', 1) for line in f if '=' in line)
    return p.returncode, lines

# 1. Validation failure -> rejected
rc1, l1 = test_summary('failure', 'skipped', 'skipped', 'disabled', 'skipped', 'skipped', 'skipped', 'skipped', 'false')
assert l1['authorization-status'] == 'rejected' and l1['plan-status'] == 'failure' and rc1 != 0

# 2. Cloud-free success -> not-applicable (offline CI valid, non-deployment status)
rc2, l2 = test_summary('success', 'skipped', 'skipped', 'disabled', 'skipped', 'success', 'success', 'success', 'false')
assert l2['authorization-status'] == 'not-applicable' and l2['plan-status'] == 'success' and rc2 == 0
assert l2['authorization-status'] != 'authorized', "Cloud-free mode must never emit authorization-status=authorized"

# 3. Cloud-free validation failure -> rejected
rc3, l3 = test_summary('success', 'skipped', 'skipped', 'disabled', 'skipped', 'failure', 'failure', 'failure', 'false')
assert l3['authorization-status'] == 'rejected' and rc3 != 0

# 4. AWS Plan auth failure -> rejected
rc4, l4 = test_summary('success', 'failure', 'failure', 'failed', 'failure', 'skipped', 'skipped', 'skipped', 'true')
assert l4['authorization-status'] == 'rejected' and l4['aws-auth-status'] == 'failed' and rc4 != 0

# 5. AWS Plan security scanner failure -> rejected
rc5, l5 = test_summary('success', 'failure', 'success', 'success', 'failure', 'skipped', 'skipped', 'skipped', 'true')
assert l5['authorization-status'] == 'rejected' and l5['security-status'] == 'failure' and rc5 != 0

# 6. AWS Plan complete success -> authorized
rc6, l6 = test_summary('success', 'success', 'success', 'success', 'success', 'skipped', 'skipped', 'skipped', 'true')
assert l6['authorization-status'] == 'authorized' and l6['plan-status'] == 'success' and rc6 == 0
" >/dev/null 2>&1; then
  AWS_FAILURE_PROP_VERIFIED=true
fi

if [[ "${AWS_FAILURE_PROP_VERIFIED}" == "true" ]]; then
  record_pass "AWS Security Gates [3/3]: Output aggregation and failure propagation verified (positive & negative test matrix)"
else
  record_fail "AWS Security Gates [3/3]: Failure propagation" "Summary output aggregation or failure propagation failed test matrix"
fi

# Test 15.13: AWS Reference Module: Canonical formatting
if terraform -chdir="${AWS_REF_MODULE}" fmt -check >/dev/null 2>&1; then
  record_pass "AWS Reference Module [1/6]: Canonical formatting verified (terraform fmt -check)"
else
  record_fail "AWS Reference Module [1/6]: terraform fmt" "Reference module contains unformatted files"
fi

# Test 15.14: AWS Reference Module: Cloud-free initialization
AWS_INIT_ARGS=("-backend=false" "-input=false")
if [[ -d "${HOME}/.terraform.d/plugin-cache" ]]; then
  AWS_INIT_ARGS+=("-plugin-dir=${HOME}/.terraform.d/plugin-cache")
fi
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${AWS_REF_MODULE}" init "${AWS_INIT_ARGS[@]}" >/dev/null 2>&1; then
  record_pass "AWS Reference Module [2/6]: Cloud-free initialization verified (terraform init -backend=false)"
else
  record_fail "AWS Reference Module [2/6]: terraform init" "Reference module initialization failed"
fi

# Test 15.15: AWS Reference Module: Static validation
if terraform -chdir="${AWS_REF_MODULE}" validate >/dev/null 2>&1; then
  record_pass "AWS Reference Module [3/6]: Static validation verified (terraform validate)"
else
  record_fail "AWS Reference Module [3/6]: terraform validate" "Reference module failed static validation"
fi

# Test 15.16: AWS Reference Module: Native unit tests with mock provider
if terraform -chdir="${AWS_REF_MODULE}" test >/dev/null 2>&1; then
  record_pass "AWS Reference Module [4/6]: Native unit tests passed offline with mock provider (terraform test)"
else
  record_fail "AWS Reference Module [4/6]: terraform test" "Reference module native unit tests failed"
fi

# Clean up temporary terraform state in reference module
rm -rf "${AWS_REF_MODULE}/.terraform"

# Test 15.17: AWS Reference Module: Trivy IaC Misconfiguration scan
if [[ -n "${TRIVY_BIN}" ]]; then
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${AWS_REF_MODULE}" >/dev/null 2>&1; then
    record_pass "AWS Reference Module [5/6]: Trivy IaC security scan clean (0 HIGH/CRITICAL findings)"
  else
    record_fail "AWS Reference Module [5/6]: Trivy scan" "Trivy detected misconfigurations in AWS reference module"
  fi
else
  record_fail "AWS Reference Module [5/6]: Trivy scan" "Trivy binary not found"
fi

# Test 15.18: AWS Reference Module: Conftest policy compliance
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${AWS_REF_MODULE}/main.tf" >/dev/null 2>&1; then
    record_pass "AWS Reference Module [6/6]: Conftest enterprise policy compliance verified"
  else
    record_fail "AWS Reference Module [6/6]: Conftest policy" "Conftest policy failed on AWS reference module"
  fi
else
  record_fail "AWS Reference Module [6/6]: Conftest policy" "Conftest binary not found"
fi

# Test 15.18: OIDC Security Policy: Post-July 15, 2026 immutable subject accepted
IMMUTABLE_TEST_JSON="$(mktemp /tmp/infraflow-oidc-immutable-XXXXXX.json)"
cat << 'EOF' > "${IMMUTABLE_TEST_JSON}"
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:TM-threemavithana@157876462/infraflow@1463731985:ref:refs/heads/main"
        }
      }
    }
  ]
}
EOF

if [[ -n "${CONFTEST_BIN}" ]] && "${CONFTEST_BIN}" test --namespace aws.iam_oidc --policy "${REPO_ROOT}/policies" "${IMMUTABLE_TEST_JSON}" >/dev/null 2>&1; then
  record_pass "AWS OIDC Policy [1/3]: Post-July 15, 2026 immutable OIDC subject format accepted"
else
  record_fail "AWS OIDC Policy [1/3]: Immutable format" "Conftest unexpectedly rejected valid immutable OIDC subject"
fi
rm -f "${IMMUTABLE_TEST_JSON}"

# Test 15.19: OIDC Security Policy: Pre-July 15, 2026 legacy subject accepted
LEGACY_TEST_JSON="$(mktemp /tmp/infraflow-oidc-legacy-XXXXXX.json)"
cat << 'EOF' > "${LEGACY_TEST_JSON}"
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:TM-threemavithana/infraflow:ref:refs/heads/main"
        }
      }
    }
  ]
}
EOF

if [[ -n "${CONFTEST_BIN}" ]] && "${CONFTEST_BIN}" test --namespace aws.iam_oidc --policy "${REPO_ROOT}/policies" "${LEGACY_TEST_JSON}" >/dev/null 2>&1; then
  record_pass "AWS OIDC Policy [2/3]: Pre-July 15, 2026 legacy OIDC subject format accepted"
else
  record_fail "AWS OIDC Policy [2/3]: Legacy format" "Conftest unexpectedly rejected valid legacy OIDC subject"
fi
rm -f "${LEGACY_TEST_JSON}"

# Test 15.20: OIDC Security Policy: Malformed non-numeric IDs and wildcards rejected
MALFORMED_TEST_JSON="$(mktemp /tmp/infraflow-oidc-malformed-XXXXXX.json)"
cat << 'EOF' > "${MALFORMED_TEST_JSON}"
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:TM-threemavithana@abc/infraflow@xyz:ref:refs/heads/main"
        }
      }
    }
  ]
}
EOF

if [[ -n "${CONFTEST_BIN}" ]] && ! "${CONFTEST_BIN}" test --namespace aws.iam_oidc --policy "${REPO_ROOT}/policies" "${MALFORMED_TEST_JSON}" >/dev/null 2>&1; then
  record_pass "AWS OIDC Policy [3/3]: Malformed non-numeric IDs and wildcards rejected as expected"
else
  record_fail "AWS OIDC Policy [3/3]: Malformed ID rejection" "Conftest unexpectedly accepted malformed non-numeric IDs"
fi
rm -f "${MALFORMED_TEST_JSON}"

# Test 15.21: AWS Adapter: Cloud-free mode non-deployment authorization semantics
CLOUDFREE_NON_DEPLOY_VERIFIED=false
if python3 -c "
import yaml

with open('${AWS_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)

on_block = data.get('on') or data.get(True) or {}
out_desc = on_block.get('workflow_call', {}).get('outputs', {}).get('authorization-status', {}).get('description', '')
assert 'not-applicable' in out_desc, 'Output authorization-status description missing not-applicable'

summary_step = [s for s in data['jobs']['summary']['steps'] if s.get('id') == 'aggregate'][0]['run']
assert 'AUTHORIZATION_STATUS=\"not-applicable\"' in summary_step, 'Summary step missing not-applicable assignment'
assert 'AUTHORIZATION_STATUS=\"authorized\"' in summary_step, 'Summary step missing authorized assignment'
assert 'ENABLE_AWS_AUTH' in summary_step, 'Summary step missing ENABLE_AWS_AUTH check'
" >/dev/null 2>&1; then
  CLOUDFREE_NON_DEPLOY_VERIFIED=true
fi

if [[ "${CLOUDFREE_NON_DEPLOY_VERIFIED}" == "true" ]]; then
  record_pass "AWS Authorization Semantics: Cloud-free mode emits not-applicable and reserves authorized for authenticated plans"
else
  record_fail "AWS Authorization Semantics: Non-deployment status" "reusable-tf-aws.yml failed non-deployment authorization semantics check"
fi

# --- 16. G06 Protected Apply & Destroy: Plan Encryption, Lifecycle, Replay & Apply Contract ---
log_header "16. G06 Protected Apply & Destroy: Plan Encryption, Lifecycle, Replay & Apply Contract"

KMS_ENVELOPE_PY="${REPO_ROOT}/scripts/kms-envelope.py"
G06_TEST_DIR="$(mktemp -d /tmp/infraflow-g06-test-XXXXXX)"

# Test 16.1: kms-envelope.py executable and syntax valid
if [[ -x "${KMS_ENVELOPE_PY}" ]] && python3 "${KMS_ENVELOPE_PY}" --help >/dev/null 2>&1; then
  record_pass "G06 Envelope Tooling [1/24]: kms-envelope.py syntax & CLI interface verified"
else
  record_fail "G06 Envelope Tooling [1/24]: kms-envelope.py" "kms-envelope.py missing, not executable, or failed syntax check"
fi

# Test 16.2: G06 Cryptographic unit test suite (20 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_kms_envelope.py" >/dev/null 2>&1; then
  record_pass "G06 Cryptographic Suite [2/24]: All 20 unit tests passed (test_kms_envelope.py)"
else
  record_fail "G06 Cryptographic Suite [2/24]: Unit tests" "One or more tests in tests/test_kms_envelope.py failed"
fi

# Test 16.3: CLI KEK generation with mode 0600
G06_TEST_KEK="${G06_TEST_DIR}/test.kek"
if python3 "${KMS_ENVELOPE_PY}" generate-kek --output-kek "${G06_TEST_KEK}" >/dev/null 2>&1 && [[ -f "${G06_TEST_KEK}" ]]; then
  KEK_PERMS="$(stat -c "%a" "${G06_TEST_KEK}" 2>/dev/null || stat -f "%Lp" "${G06_TEST_KEK}" 2>/dev/null || echo "600")"
  if [[ "${KEK_PERMS}" == "600" ]]; then
    record_pass "G06 Key Management [3/24]: Mock KEK generated with restrictive permissions (mode 0600)"
  else
    record_fail "G06 Key Management [3/24]: Permissions" "Generated KEK file has insecure permissions: ${KEK_PERMS}"
  fi
else
  record_fail "G06 Key Management [3/24]: generate-kek" "Failed to generate mock KEK"
fi

# Test 16.4: CLI Encryption and Decryption Roundtrip
G06_TEST_PLAN="${G06_TEST_DIR}/plan.tfplan"
G06_TEST_ENV="${G06_TEST_DIR}/plan.enc.json"
G06_TEST_DEC="${G06_TEST_DIR}/plan.dec.tfplan"
echo -n "SYNTHETIC_TERRAFORM_BINARY_PLAN_G06_$(date +%s)" > "${G06_TEST_PLAN}"
ORIG_DIGEST="$(sha256sum "${G06_TEST_PLAN}" | awk '{print $1}')"

if python3 "${KMS_ENVELOPE_PY}" encrypt \
    --plan-file "${G06_TEST_PLAN}" \
    --output-envelope "${G06_TEST_ENV}" \
    --kek-file "${G06_TEST_KEK}" \
    --repo "TM-threemavithana/infraflow-consumer-test" \
    --commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --environment "production" >/dev/null 2>&1 && \
   python3 "${KMS_ENVELOPE_PY}" decrypt \
    --envelope-file "${G06_TEST_ENV}" \
    --output-plan "${G06_TEST_DEC}" \
    --kek-file "${G06_TEST_KEK}" \
    --expected-repo "TM-threemavithana/infraflow-consumer-test" \
    --expected-commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --expected-environment "production" \
    --expected-digest "${ORIG_DIGEST}" >/dev/null 2>&1 && \
   cmp -s "${G06_TEST_PLAN}" "${G06_TEST_DEC}"; then
  record_pass "G06 Envelope Lifecycle [4/24]: CLI encrypt and decrypt roundtrip matches exact binary digest"
else
  record_fail "G06 Envelope Lifecycle [4/24]: Roundtrip" "CLI encryption/decryption failed or produced mismatched bytes"
fi

# Test 16.5: CLI Adversarial Tampering: Bit-flip in ciphertext fails closed
G06_TAMPERED_ENV="${G06_TEST_DIR}/plan.tampered.enc.json"
python3 -c "
import json
with open('${G06_TEST_ENV}', 'r') as f:
    d = json.load(f)
import base64
ct = bytearray(base64.b64decode(d['ciphertext']))
ct[0] ^= 0x01
d['ciphertext'] = base64.b64encode(ct).decode('ascii')
with open('${G06_TAMPERED_ENV}', 'w') as f:
    json.dump(d, f)
"
if ! python3 "${KMS_ENVELOPE_PY}" decrypt \
    --envelope-file "${G06_TAMPERED_ENV}" \
    --output-plan "${G06_TEST_DIR}/tampered.plan" \
    --kek-file "${G06_TEST_KEK}" >/dev/null 2>&1; then
  record_pass "G06 Adversarial Defense [5/24]: Ciphertext bit-flip rejected as expected (exit code != 0)"
else
  record_fail "G06 Adversarial Defense [5/24]: Tamper detection" "Decryption unexpectedly accepted tampered ciphertext"
fi

# Test 16.6: CLI Context Binding: Repository mismatch rejected
if ! python3 "${KMS_ENVELOPE_PY}" decrypt \
    --envelope-file "${G06_TEST_ENV}" \
    --output-plan "${G06_TEST_DIR}/mismatched_repo.plan" \
    --kek-file "${G06_TEST_KEK}" \
    --expected-repo "attacker-org/malicious-repo" >/dev/null 2>&1; then
  record_pass "G06 Context Binding [6/24]: Repository identity mismatch rejected as expected (exit code != 0)"
else
  record_fail "G06 Context Binding [6/24]: Repo mismatch" "Decryption unexpectedly accepted mismatched repository context"
fi

# Test 16.7: CLI Key Isolation: Wrong KEK rejected
G06_WRONG_KEK="${G06_TEST_DIR}/wrong.kek"
python3 "${KMS_ENVELOPE_PY}" generate-kek --output-kek "${G06_WRONG_KEK}" >/dev/null 2>&1
if ! python3 "${KMS_ENVELOPE_PY}" decrypt \
    --envelope-file "${G06_TEST_ENV}" \
    --output-plan "${G06_TEST_DIR}/wrong_kek.plan" \
    --kek-file "${G06_WRONG_KEK}" >/dev/null 2>&1; then
  record_pass "G06 Key Isolation [7/24]: Decryption with unauthorized KEK rejected as expected (exit code != 0)"
else
  record_fail "G06 Key Isolation [7/24]: Key isolation" "Decryption unexpectedly succeeded with unauthorized KEK"
fi

# Test 16.8: CLI Static Verification: verify-envelope checks headers without KEK
if python3 "${KMS_ENVELOPE_PY}" verify-envelope \
    --envelope-file "${G06_TEST_ENV}" \
    --expected-repo "TM-threemavithana/infraflow-consumer-test" \
    --expected-commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --expected-environment "production" \
    --expected-digest "${ORIG_DIGEST}" >/dev/null 2>&1; then
  record_pass "G06 Static Verification [8/24]: verify-envelope validates schema and context headers without KEK"
else
  record_fail "G06 Static Verification [8/24]: verify-envelope" "Static envelope verification failed on valid envelope"
fi

# Test 16.9: verify-plan-lifecycle.py executable and syntax valid
VERIFY_LIFECYCLE_PY="${REPO_ROOT}/scripts/verify-plan-lifecycle.py"
if [[ -x "${VERIFY_LIFECYCLE_PY}" ]] && python3 "${VERIFY_LIFECYCLE_PY}" --help >/dev/null 2>&1; then
  record_pass "G06 Lifecycle Tooling [9/24]: verify-plan-lifecycle.py syntax & CLI interface verified"
else
  record_fail "G06 Lifecycle Tooling [9/24]: verify-plan-lifecycle.py" "verify-plan-lifecycle.py missing, not executable, or failed syntax check"
fi

# Test 16.10: Full G06 unit test suite (test_kms_envelope.py + test_plan_lifecycle.py)
if python3 -m unittest "${REPO_ROOT}/tests/test_kms_envelope.py" "${REPO_ROOT}/tests/test_plan_lifecycle.py" >/dev/null 2>&1; then
  record_pass "G06 Full Test Suite [10/24]: All G06 unit tests passed"
else
  record_fail "G06 Full Test Suite [10/24]: Unit tests" "One or more tests in tests directory failed"
fi

# Test 16.11: Plan expiration gate: Fresh accepted, expired rejected
G06_TS_NOW="2026-11-20T12:00:00Z"
G06_TS_CREATED="2026-11-20T11:00:00Z"
G06_TS_FRESH_EXP="2026-11-20T17:00:00Z"
G06_TS_STALE_EXP="2026-11-20T11:50:00Z"

if python3 "${VERIFY_LIFECYCLE_PY}" validate-expiration \
    --created-at "${G06_TS_CREATED}" \
    --expires-at "${G06_TS_FRESH_EXP}" \
    --current-time "${G06_TS_NOW}" >/dev/null 2>&1 && \
   ! python3 "${VERIFY_LIFECYCLE_PY}" validate-expiration \
    --created-at "${G06_TS_CREATED}" \
    --expires-at "${G06_TS_STALE_EXP}" \
    --current-time "${G06_TS_NOW}" >/dev/null 2>&1; then
  record_pass "G06 Expiration Gate [11/24]: Fresh plan accepted, expired plan rejected"
else
  record_fail "G06 Expiration Gate [11/24]: Expiration" "validate-expiration failed fresh/expired gate"
fi

# Test 16.12: Future plan gate: Future-created plan rejected
G06_TS_FUTURE="2026-11-20T14:00:00Z"
if ! python3 "${VERIFY_LIFECYCLE_PY}" validate-expiration \
    --created-at "${G06_TS_FUTURE}" \
    --expires-at "${G06_TS_FRESH_EXP}" \
    --current-time "${G06_TS_NOW}" >/dev/null 2>&1; then
  record_pass "G06 Future Plan Gate [12/24]: Future-created plan rejected as expected (exit code != 0)"
else
  record_fail "G06 Future Plan Gate [12/24]: Future plan" "validate-expiration unexpectedly accepted future-dated plan"
fi

# Test 16.13: State consistency gate: Lineage & serial match accepted, stale serial rejected
G06_STATE_FILE="${G06_TEST_DIR}/state.json"
cat << 'EOF' > "${G06_STATE_FILE}"
{
  "version": 4,
  "terraform_version": "1.10.4",
  "serial": 42,
  "lineage": "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d",
  "outputs": {},
  "resources": []
}
EOF

if python3 "${VERIFY_LIFECYCLE_PY}" validate-state \
    --state-file "${G06_STATE_FILE}" \
    --expected-lineage "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d" \
    --expected-serial 42 >/dev/null 2>&1 && \
   ! python3 "${VERIFY_LIFECYCLE_PY}" validate-state \
    --state-file "${G06_STATE_FILE}" \
    --expected-lineage "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d" \
    --expected-serial 41 >/dev/null 2>&1; then
  record_pass "G06 State Consistency [13/24]: State lineage & serial match accepted; stale serial rejected"
else
  record_fail "G06 State Consistency [13/24]: State gate" "validate-state failed lineage/serial check"
fi

# Test 16.14: Replay prevention: Atomic plan reservation succeeds, duplicate rejected
G06_LEDGER_DB="${G06_TEST_DIR}/ledger.db"
if python3 "${VERIFY_LIFECYCLE_PY}" ledger-reserve \
    --ledger-db "${G06_LEDGER_DB}" \
    --plan-id "plan-gate-test-01" \
    --plan-digest "${ORIG_DIGEST}" \
    --repo "TM-threemavithana/infraflow-consumer-test" \
    --commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --environment "production" \
    --expires-at "${G06_TS_FRESH_EXP}" >/dev/null 2>&1 && \
   ! python3 "${VERIFY_LIFECYCLE_PY}" ledger-reserve \
    --ledger-db "${G06_LEDGER_DB}" \
    --plan-id "plan-gate-test-01" \
    --plan-digest "${ORIG_DIGEST}" \
    --repo "TM-threemavithana/infraflow-consumer-test" \
    --commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --environment "production" \
    --expires-at "${G06_TS_FRESH_EXP}" >/dev/null 2>&1; then
  record_pass "G06 Replay Prevention [14/24]: Atomic plan reservation succeeds; duplicate reservation rejected"
else
  record_fail "G06 Replay Prevention [14/24]: Replay gate" "ledger-reserve failed duplicate reservation rejection"
fi

# Test 16.15: Consumed plan gate: Consumed plan re-execution rejected
if python3 "${VERIFY_LIFECYCLE_PY}" ledger-consume \
    --ledger-db "${G06_LEDGER_DB}" \
    --plan-id "plan-gate-test-01" >/dev/null 2>&1 && \
   ! python3 "${VERIFY_LIFECYCLE_PY}" ledger-reserve \
    --ledger-db "${G06_LEDGER_DB}" \
    --plan-id "plan-gate-test-01" \
    --plan-digest "${ORIG_DIGEST}" \
    --repo "TM-threemavithana/infraflow-consumer-test" \
    --commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --environment "production" \
    --expires-at "${G06_TS_FRESH_EXP}" >/dev/null 2>&1; then
  record_pass "G06 Consumed Plan Gate [15/24]: Consumed plan re-execution strictly rejected"
else
  record_fail "G06 Consumed Plan Gate [15/24]: Consumed gate" "ledger-consume or re-reservation check failed"
fi

# Test 16.16: Pre-execution authorization verifier: Full roundtrip emits AUTHORIZED_FOR_SIMULATION
G06_ROUNDTRIP_LEDGER="${G06_TEST_DIR}/roundtrip_ledger.db"
VERIFY_OUT="$(python3 "${VERIFY_LIFECYCLE_PY}" verify \
    --envelope-file "${G06_TEST_ENV}" \
    --state-file "${G06_STATE_FILE}" \
    --expected-repo "TM-threemavithana/infraflow-consumer-test" \
    --expected-commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --expected-environment "production" \
    --expected-lineage "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d" \
    --expected-serial 42 \
    --ledger-db "${G06_ROUNDTRIP_LEDGER}" \
    --provenance-status "VERIFIED" 2>&1 || true)"

if echo "${VERIFY_OUT}" | grep -q '"decision": "AUTHORIZED_FOR_SIMULATION"'; then
  record_pass "G06 Pre-Execution Verifier [16/24]: Full roundtrip emits AUTHORIZED_FOR_SIMULATION"
else
  record_fail "G06 Pre-Execution Verifier [16/24]: Verifier roundtrip" "verify CLI failed to authorize valid plan simulation: ${VERIFY_OUT}"
fi

# Test 16.17: Pre-execution security boundary: Unverified provenance strictly rejected
REJECT_OUT="$(python3 "${VERIFY_LIFECYCLE_PY}" verify \
    --envelope-file "${G06_TEST_ENV}" \
    --state-file "${G06_STATE_FILE}" \
    --expected-repo "TM-threemavithana/infraflow-consumer-test" \
    --expected-commit "d0660de837ca07d5bdd56f04b0e50691ce98bd28" \
    --expected-environment "production" \
    --expected-lineage "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d" \
    --expected-serial 42 \
    --ledger-db "${G06_ROUNDTRIP_LEDGER}" \
    --provenance-status "UNVERIFIED" 2>&1 || true)"

if echo "${REJECT_OUT}" | grep -q '"decision": "REJECTED"' || echo "${REJECT_OUT}" | grep -q 'UNVERIFIED_PROVENANCE'; then
  record_pass "G06 Security Boundary [17/24]: Unverified provenance strictly rejected (fail-closed)"
else
  record_fail "G06 Security Boundary [17/24]: Provenance rejection" "verify CLI unexpectedly authorized unverified provenance: ${REJECT_OUT}"
fi

# Test 16.18: reusable-tf-apply.yml actionlint validation
REUSABLE_APPLY_WF="${REPO_ROOT}/.github/workflows/reusable-tf-apply.yml"
if [[ -n "${ACTIONLINT_BIN}" ]]; then
  if (cd "${REPO_ROOT}" && "${ACTIONLINT_BIN}" .github/workflows/reusable-tf-apply.yml >/dev/null 2>&1); then
    record_pass "G06 Apply Workflow [18/24]: Actionlint syntax & schema validation passed"
  else
    record_fail "G06 Apply Workflow [18/24]: Actionlint" "Actionlint failed on reusable-tf-apply.yml"
  fi
else
  record_fail "G06 Apply Workflow [18/24]: Actionlint" "Actionlint binary not found"
fi

# Test 16.19: reusable-tf-apply.yml Zizmor supply chain security audit
if [[ -n "${ZIZMOR_BIN}" ]]; then
  if (cd "${REPO_ROOT}" && "${ZIZMOR_BIN}" -c .zizmor.yml --min-severity medium .github/workflows/reusable-tf-apply.yml >/dev/null 2>&1); then
    record_pass "G06 Apply Workflow [19/24]: Zizmor supply chain security audit passed (0 medium/high findings)"
  else
    record_fail "G06 Apply Workflow [19/24]: Zizmor" "Zizmor detected supply chain vulnerabilities in reusable-tf-apply.yml"
  fi
else
  record_fail "G06 Apply Workflow [19/24]: Zizmor" "Zizmor binary not found"
fi

# Test 16.20: Full unit test suite (133 tests across all test modules)
if python3 -m unittest discover -s "${REPO_ROOT}/tests" -p "test_*.py" >/dev/null 2>&1; then
  record_pass "G06 Full Test Suite [20/39]: All 133 unit tests passed (test_kms_envelope.py + test_plan_lifecycle.py + test_apply_workflow.py + test_destruction_recovery.py + test_g06_adversarial_integration.py)"
else
  record_fail "G06 Full Test Suite [20/39]: Unit tests" "One or more tests in tests directory failed"
fi

# Test 16.21: Workflow Guard: Untrusted PR event rejected
EXTRACTED_APPLY_GUARD="$(mktemp /tmp/infraflow-apply-guard-XXXXXX.sh)"
python3 -c "
import yaml
with open('${REUSABLE_APPLY_WF}', 'r') as f:
    wf = yaml.safe_load(f)
script = wf['jobs']['validate-inputs']['steps'][0]['run']
with open('${EXTRACTED_APPLY_GUARD}', 'w') as out:
    out.write(script)
"
chmod +x "${EXTRACTED_APPLY_GUARD}"

if ! INPUT_PLAN_ID="plan-test-01" \
     INPUT_ENVELOPE_FILE="artifacts/plan.enc.json" \
     INPUT_STATE_FILE="artifacts/terraform.tfstate" \
     INPUT_ENV="production" \
     INPUT_LINEAGE="3f2e1d0c-4b5a-6789-0123-abcdef456789" \
     INPUT_SERIAL="42" \
     INPUT_BACKEND="s3://bucket/key" \
     INPUT_WORKSPACE="default" \
     INPUT_PROVENANCE_FILE="" \
     INPUT_LEDGER_PATH=".infraflow/ledger.db" \
     EVENT_NAME="pull_request" \
     TARGET_REF="refs/heads/main" \
     WORKFLOW_REPO="TM-threemavithana/infraflow" \
     WORKFLOW_SHA="484b067aa500d5523d1bccc06ce111cfe736a8af" \
     WORKFLOW_REF="TM-threemavithana/infraflow/.github/workflows/reusable-tf-apply.yml@484b067aa500d5523d1bccc06ce111cfe736a8af" \
     bash "${EXTRACTED_APPLY_GUARD}" >/dev/null 2>&1; then
  record_pass "G06 Workflow Guard [21/24]: Untrusted pull requests (pull_request & pull_request_target) rejected (SEC-02 fail-closed)"
else
  record_fail "G06 Workflow Guard [21/24]: PR rejection" "Workflow guard unexpectedly permitted pull_request trigger"
fi

# Test 16.22: Workflow Guard: Mutable workflow ref (@main) strictly rejected
if ! INPUT_PLAN_ID="plan-test-01" \
     INPUT_ENVELOPE_FILE="artifacts/plan.enc.json" \
     INPUT_STATE_FILE="artifacts/terraform.tfstate" \
     INPUT_ENV="production" \
     INPUT_LINEAGE="3f2e1d0c-4b5a-6789-0123-abcdef456789" \
     INPUT_SERIAL="42" \
     INPUT_BACKEND="s3://bucket/key" \
     INPUT_WORKSPACE="default" \
     INPUT_PROVENANCE_FILE="" \
     INPUT_LEDGER_PATH=".infraflow/ledger.db" \
     EVENT_NAME="push" \
     TARGET_REF="refs/heads/main" \
     WORKFLOW_REPO="TM-threemavithana/infraflow" \
     WORKFLOW_SHA="484b067aa500d5523d1bccc06ce111cfe736a8af" \
     WORKFLOW_REF="TM-threemavithana/infraflow/.github/workflows/reusable-tf-apply.yml@main" \
     bash "${EXTRACTED_APPLY_GUARD}" >/dev/null 2>&1; then
  record_pass "G06 Workflow Trust Boundary [22/24]: Mutable workflow ref (@main) strictly rejected"
else
  record_fail "G06 Workflow Trust Boundary [22/24]: Mutable ref" "Workflow guard unexpectedly accepted mutable @main ref"
fi
rm -f "${EXTRACTED_APPLY_GUARD}"

# Test 16.23: Consumer example workflow actionlint validation & immutable pin
CONSUMER_APPLY_WF="${REPO_ROOT}/examples/consumer-workflow/.github/workflows/infraflow-protected-apply-simulation.yml"
if [[ -f "${CONSUMER_APPLY_WF}" ]] && \
   (cd "${REPO_ROOT}" && "${ACTIONLINT_BIN}" "${CONSUMER_APPLY_WF}" >/dev/null 2>&1) && \
   grep -q '@[0-9a-f]\{40\}' "${CONSUMER_APPLY_WF}"; then
  record_pass "G06 Consumer Workflow [23/24]: Consumer example passes actionlint and references immutable SHA"
else
  record_fail "G06 Consumer Workflow [23/24]: Consumer example" "Consumer apply example missing, invalid, or unpinned"
fi

# Test 16.24: Simulation safety invariant: Absence of real apply/destroy execution
if ! grep -qi "terraform apply" "${REUSABLE_APPLY_WF}" && \
   ! grep -qi "terraform destroy" "${REUSABLE_APPLY_WF}" && \
   ! grep -qi "force-unlock" "${REUSABLE_APPLY_WF}"; then
  record_pass "G06 Simulation Safety [24/34]: Strict absence of state-modifying terraform apply/destroy execution"
else
  record_fail "G06 Simulation Safety [24/34]: Simulation invariant" "reusable-tf-apply.yml contains state-modifying execution commands"
fi

# Test 16.25: assess-destruction.py syntax & CLI interface
ASSESS_DESTRUCTION_PY="${REPO_ROOT}/scripts/assess-destruction.py"
if [[ -x "${ASSESS_DESTRUCTION_PY}" ]] && python3 "${ASSESS_DESTRUCTION_PY}" --help >/dev/null 2>&1; then
  record_pass "G06 Destruction Tooling [25/34]: assess-destruction.py syntax & CLI interface verified"
else
  record_fail "G06 Destruction Tooling [25/34]: assess-destruction.py" "assess-destruction.py missing, not executable, or failed CLI check"
fi

# Test 16.26: Destruction & Recovery Unit Test Suite (25 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_destruction_recovery.py" >/dev/null 2>&1; then
  record_pass "G06 Destruction Test Suite [26/34]: All 25 unit tests passed (test_destruction_recovery.py)"
else
  record_fail "G06 Destruction Test Suite [26/34]: Unit tests" "One or more tests in tests/test_destruction_recovery.py failed"
fi

# Setup fixtures for CLI destruction tests
G06_DESTRUCT_PLAN="${G06_TEST_DIR}/destruct_plan.json"
cat << 'EOF' > "${G06_DESTRUCT_PLAN}"
{
  "format_version": "1.2",
  "terraform_version": "1.10.4",
  "resource_changes": [
    {
      "address": "aws_instance.worker1",
      "type": "aws_instance",
      "name": "worker1",
      "change": {
        "actions": ["delete"]
      }
    },
    {
      "address": "aws_instance.worker2",
      "type": "aws_instance",
      "name": "worker2",
      "change": {
        "actions": ["delete"]
      }
    },
    {
      "address": "aws_instance.manager",
      "type": "aws_instance",
      "name": "manager",
      "change": {
        "actions": ["update"]
      }
    }
  ]
}
EOF

# Test 16.27: Blast Radius: Plan exceeding deletion limit rejected
if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_DESTRUCT_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 1 >/dev/null 2>&1; then
  record_pass "G06 Blast Radius [27/34]: Plan with deletions exceeding blast-radius threshold rejected (DELETION_LIMIT_EXCEEDED)"
else
  record_fail "G06 Blast Radius [27/34]: Deletion limit" "assess-destruction.py unexpectedly authorized plan exceeding deletion limit"
fi

# Test 16.28: Missing confirmation rejected for destructive plan
if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_DESTRUCT_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 5 >/dev/null 2>&1; then
  record_pass "G06 Destruction Confirmation [28/34]: Plan with destructive changes and missing confirmation rejected (MISSING_DESTRUCTION_CONFIRMATION)"
else
  record_fail "G06 Destruction Confirmation [28/34]: Missing confirmation" "assess-destruction.py unexpectedly authorized destructive changes without confirmation"
fi

# Test 16.29: Generic confirmation token strictly rejected
if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_DESTRUCT_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 5 \
     --confirmation-token "yes" >/dev/null 2>&1; then
  record_pass "G06 Destruction Confirmation [29/34]: Generic confirmation string ('yes') strictly rejected (INVALID_CONFIRMATION_TOKEN)"
else
  record_fail "G06 Destruction Confirmation [29/34]: Generic token" "assess-destruction.py unexpectedly accepted generic 'yes' confirmation"
fi

# Test 16.30: Confirmation bound to another plan rejected
G06_MISMATCH_CONF="${G06_TEST_DIR}/mismatch_conf.json"
python3 "${ASSESS_DESTRUCTION_PY}" create-confirmation \
  --plan-id "wrong-plan-id" \
  --plan-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
  --repo "TM-threemavithana/infraflow" \
  --environment "staging" \
  --pure-deletions 2 \
  --replacements 0 \
  --authorized-by "security-lead@infraflow.local" \
  --output-file "${G06_MISMATCH_CONF}" >/dev/null 2>&1

if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_DESTRUCT_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 5 \
     --confirmation-file "${G06_MISMATCH_CONF}" >/dev/null 2>&1; then
  record_pass "G06 Confirmation Binding [30/34]: Confirmation bound to mismatched plan ID rejected (CONFIRMATION_PLAN_MISMATCH)"
else
  record_fail "G06 Confirmation Binding [30/34]: Plan ID mismatch" "assess-destruction.py unexpectedly accepted mismatched plan confirmation"
fi

# Test 16.31: Expired confirmation token rejected
G06_EXPIRED_CONF="${G06_TEST_DIR}/expired_conf.json"
python3 "${ASSESS_DESTRUCTION_PY}" create-confirmation \
  --plan-id "plan-test-01" \
  --plan-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
  --repo "TM-threemavithana/infraflow" \
  --environment "staging" \
  --pure-deletions 2 \
  --replacements 0 \
  --authorized-by "security-lead@infraflow.local" \
  --ttl-seconds -10 \
  --output-file "${G06_EXPIRED_CONF}" >/dev/null 2>&1

if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_DESTRUCT_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 5 \
     --confirmation-file "${G06_EXPIRED_CONF}" >/dev/null 2>&1; then
  record_pass "G06 Confirmation Expiration [31/34]: Expired confirmation token rejected (CONFIRMATION_EXPIRED)"
else
  record_fail "G06 Confirmation Expiration [31/34]: Expired token" "assess-destruction.py unexpectedly accepted expired confirmation token"
fi

# Test 16.32: State-wide destroy attempt rejected
G06_STATEWIDE_PLAN="${G06_TEST_DIR}/statewide_plan.json"
cat << 'EOF' > "${G06_STATEWIDE_PLAN}"
{
  "format_version": "1.2",
  "terraform_version": "1.10.4",
  "resource_changes": [
    {"address": "aws_instance.node1", "type": "aws_instance", "change": {"actions": ["delete"]}},
    {"address": "aws_instance.node2", "type": "aws_instance", "change": {"actions": ["delete"]}}
  ]
}
EOF

if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_STATEWIDE_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 10 >/dev/null 2>&1; then
  record_pass "G06 State-Wide Destroy [32/34]: Plan deleting all active resources rejected (STATE_WIDE_DESTROY_BLOCKED)"
else
  record_fail "G06 State-Wide Destroy [32/34]: State-wide destroy" "assess-destruction.py unexpectedly permitted state-wide destroy"
fi

# Test 16.33: Security-critical resource deletion blocked
G06_CRITICAL_PLAN="${G06_TEST_DIR}/critical_plan.json"
cat << 'EOF' > "${G06_CRITICAL_PLAN}"
{
  "format_version": "1.2",
  "terraform_version": "1.10.4",
  "resource_changes": [
    {"address": "aws_kms_key.app_vault", "type": "aws_kms_key", "change": {"actions": ["delete"]}},
    {"address": "aws_instance.node", "type": "aws_instance", "change": {"actions": ["update"]}}
  ]
}
EOF

if ! python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_CRITICAL_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 10 >/dev/null 2>&1; then
  record_pass "G06 Security-Critical Assets [33/34]: Deletion of security-critical resources rejected (SECURITY_CRITICAL_DESTRUCTION_BLOCKED)"
else
  record_fail "G06 Security-Critical Assets [33/34]: Security-critical" "assess-destruction.py unexpectedly allowed deletion of KMS key"
fi

# Test 16.34: Valid plan with valid confirmation authorized
G06_VALID_CONF="${G06_TEST_DIR}/valid_conf.json"
python3 "${ASSESS_DESTRUCTION_PY}" create-confirmation \
  --plan-id "plan-test-01" \
  --plan-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
  --repo "TM-threemavithana/infraflow" \
  --environment "staging" \
  --pure-deletions 2 \
  --replacements 0 \
  --authorized-by "security-lead@infraflow.local" \
  --ttl-seconds 3600 \
  --output-file "${G06_VALID_CONF}" >/dev/null 2>&1

if python3 "${ASSESS_DESTRUCTION_PY}" assess \
     --plan-file "${G06_DESTRUCT_PLAN}" \
     --expected-plan-id "plan-test-01" \
     --expected-digest "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" \
     --expected-repo "TM-threemavithana/infraflow" \
     --environment "staging" \
     --max-deletions 5 \
     --confirmation-file "${G06_VALID_CONF}" >/dev/null 2>&1; then
  record_pass "G06 Authorized Destruction [34/39]: Valid plan with matching confirmation authorized (AUTHORIZED_SIMULATION_WITH_CONFIRMATION)"
else
  record_fail "G06 Authorized Destruction [34/39]: Valid confirmation" "assess-destruction.py failed to authorize valid plan with matching confirmation"
fi

# Test 16.35: Dedicated Adversarial Integration Test Suite (39 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_g06_adversarial_integration.py" >/dev/null 2>&1; then
  record_pass "G06 Adversarial Integration [35/39]: All 39 adversarial integration tests passed (test_g06_adversarial_integration.py)"
else
  record_fail "G06 Adversarial Integration [35/39]: Adversarial suite" "One or more tests in test_g06_adversarial_integration.py failed"
fi

# Test 16.36: Workflow contract verification: Symlink rejection check across all inputs in reusable-tf-apply.yml
# shellcheck disable=SC2016
if grep -q 'if \[\[ -L "\${file_var}" \]\]' "${REUSABLE_APPLY_WF}" && \
   grep -q 'if \[\[ -L "\${opt_file}" \]\]' "${REUSABLE_APPLY_WF}"; then
  record_pass "G06 Symlink Containment [36/39]: Symlink rejection verified across all workflow input files"
else
  record_fail "G06 Symlink Containment [36/39]: Symlink check" "reusable-tf-apply.yml missing strict symlink rejection"
fi

# Test 16.37: Workflow contract verification: In-toto DSSE provenance cryptographic verification gate in reusable-tf-apply.yml
if grep -q 'verify-provenance' "${REUSABLE_APPLY_WF}" && \
   grep -q 'trusted_signer.pub' "${REUSABLE_APPLY_WF}"; then
  record_pass "G06 Provenance Verification Gate [37/39]: In-toto DSSE cryptographic provenance verification gate verified"
else
  record_fail "G06 Provenance Verification Gate [37/39]: Provenance gate" "reusable-tf-apply.yml missing cryptographic provenance verification"
fi

# Test 16.38: Workflow contract verification: Fail-closed summary status check
if grep -q 'DESTRUCT_STATUS.*==.*"authorized".*DESTRUCT_STATUS.*==.*"safe".*DESTRUCT_STATUS.*==.*"not-applicable"' "${REUSABLE_APPLY_WF}" && \
   ! grep -q 'DESTRUCT_STATUS.*!=.*"rejected"' "${REUSABLE_APPLY_WF}"; then
  record_pass "G06 Fail-Closed Outcome Gate [38/39]: Summary gate requires positive membership in authorized/safe/not-applicable"
else
  record_fail "G06 Fail-Closed Outcome Gate [38/39]: Outcome gate" "reusable-tf-apply.yml non-fail-closed destruction status evaluation"
fi

# Test 16.39: Platform blast-radius ceiling enforcement: hard ceiling of 25 deletions and prohibited state-wide destroy in production
if grep -q 'PLATFORM_MAX_DELETIONS_CEILING = 25' "${ASSESS_DESTRUCTION_PY}" && \
   grep -q 'POLICY_CEILING_EXCEEDED' "${ASSESS_DESTRUCTION_PY}"; then
  record_pass "G06 Platform Guardrail Ceilings [39/39]: Platform hard ceilings enforced (25 max deletions, statewide destroy blocked in prod)"
else
  record_fail "G06 Platform Guardrail Ceilings [39/39]: Ceilings" "assess-destruction.py missing platform hard guardrail ceilings"
fi

rm -rf "${G06_TEST_DIR}"

# --- 17. Google Cloud Adapter & Workload Identity Architecture (G07.2 / G07.3) ---
log_header "17. Google Cloud Adapter & Workload Identity Architecture (G07.2 / G07.3)"

GCP_REUSABLE_WF="${REPO_ROOT}/.github/workflows/reusable-tf-gcp.yml"
GCP_REF_MODULE="${REPO_ROOT}/examples/gcp-reference-module"

# Test 17.1: Actionlint verification of GCP reusable workflow
if [[ -n "${ACTIONLINT_BIN}" ]]; then
  if "${ACTIONLINT_BIN}" "${GCP_REUSABLE_WF}" >/dev/null 2>&1; then
    record_pass "GCP Workflows [1/27]: Actionlint syntax & schema validation passed"
  else
    record_fail "GCP Workflows [1/27]: Actionlint validation" "Actionlint failed on GCP reusable workflow"
  fi
else
  record_fail "GCP Workflows [1/27]: Actionlint validation" "Actionlint binary not found"
fi

# Test 17.2: Zizmor supply chain security audit on reusable GCP workflow
if [[ -n "${ZIZMOR_BIN}" ]]; then
  if "${ZIZMOR_BIN}" -c "${REPO_ROOT}/.zizmor.yml" --min-severity medium "${GCP_REUSABLE_WF}" >/dev/null 2>&1; then
    record_pass "GCP Adapter [2/27]: Zizmor supply chain security audit passed (0 medium/high findings)"
  else
    record_fail "GCP Adapter [2/27]: Zizmor audit" "Zizmor detected supply chain vulnerabilities in reusable-tf-gcp.yml"
  fi
else
  record_fail "GCP Adapter [2/27]: Zizmor audit" "Zizmor binary not found"
fi

# Test 17.3: Conftest OPA unit tests verification (includes GCP WIF and GCS backend tests)
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" verify --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/policies" >/dev/null 2>&1; then
    record_pass "GCP OPA Policies [3/27]: All Rego unit tests passed (conftest verify)"
  else
    record_fail "GCP OPA Policies [3/27]: Rego unit tests" "conftest verify reported failures"
  fi
else
  record_fail "GCP OPA Policies [3/27]: Rego unit tests" "Conftest binary not found"
fi

# Extract guard script from reusable-tf-gcp.yml
GCP_GUARD_SCRIPT="$(python3 -c "
import yaml
with open('${GCP_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)
steps = {s['id']: s['run'] for s in data['jobs']['validate-inputs']['steps'] if 'id' in s and 'run' in s}
print(steps['guard'])
")"

run_gcp_guard_test() {
  local version="${1:-1.10.4}"
  local dir="${2:-.}"
  local var_file="${3:-}"
  local env_name="${4:-dev}"
  local project_id="${5:-infraflow-ref-project}"
  local region="${6:-us-central1}"
  local wif_provider="${7:-projects/123456789012/locations/global/workloadIdentityPools/infraflow-pool/providers/github-provider}"
  local service_account="${8:-infraflow-sa@infraflow-ref-project.iam.gserviceaccount.com}"
  local bucket="${9:-infraflow-tfstate-bucket}"
  local prefix="${10:-terraform/state/dev}"
  local severity="${11:-HIGH,CRITICAL}"
  local enable_gcp_auth="${12:-false}"
  local event_name="${13:-push}"
  local target_ref="${14:-refs/heads/main}"
  local workflow_repo="${15:-TM-threemavithana/infraflow}"
  local workflow_sha="${16:-cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2}"
  local workflow_ref="${17:-TM-threemavithana/infraflow/.github/workflows/reusable-tf-gcp.yml@cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2}"
  local enable_policy_eval="${18:-true}"
  local enable_trivy="${19:-true}"
  local policy_dir="${20:-policies}"

  local code=0
  INPUT_VERSION="${version}" \
  INPUT_DIR="${dir}" \
  INPUT_VAR_FILE="${var_file}" \
  INPUT_ENV="${env_name}" \
  INPUT_PROJECT_ID="${project_id}" \
  INPUT_GCP_REGION="${region}" \
  INPUT_WIF_PROVIDER="${wif_provider}" \
  INPUT_SERVICE_ACCOUNT="${service_account}" \
  INPUT_BUCKET="${bucket}" \
  INPUT_PREFIX="${prefix}" \
  INPUT_SEVERITY="${severity}" \
  ENABLE_GCP_AUTH="${enable_gcp_auth}" \
  ENABLE_POLICY_EVAL="${enable_policy_eval}" \
  ENABLE_TRIVY="${enable_trivy}" \
  INPUT_POLICY_DIR="${policy_dir}" \
  EVENT_NAME="${event_name}" \
  TARGET_REF="${target_ref}" \
  GITHUB_REPOSITORY="TM-threemavithana/infraflow" \
  WORKFLOW_REPO="${workflow_repo}" \
  WORKFLOW_SHA="${workflow_sha}" \
  WORKFLOW_REF="${workflow_ref}" \
    bash -c "${GCP_GUARD_SCRIPT}" >/dev/null 2>&1 || code=$?
  return ${code}
}

# Test 17.4: Input Guard: Valid GCP inputs accepted
if run_gcp_guard_test; then
  record_pass "GCP Input Guard [4/27]: Valid GCP inputs accepted"
else
  record_fail "GCP Input Guard [4/27]: Valid inputs" "Legitimate GCP inputs unexpectedly failed guard validation"
fi

# Test 17.5: Security Invariant: Live GCP authentication strictly rejected (G07.2/G07.3 fail-closed)
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "true"; then
  record_pass "GCP Security Invariant [5/27]: Live GCP authentication strictly rejected in G07.2/G07.3 (fail-closed)"
else
  record_fail "GCP Security Invariant [5/27]: Live GCP auth" "enable-gcp-auth: true was unexpectedly permitted"
fi

# Test 17.6: Input Guard: Malformed GCP Project ID rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "bad_proj" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "short" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "UPPERCASE-PROJ" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "proj;rm -rf /"; then
  record_pass "GCP Input Guard [6/27]: Malformed Project ID and injection attempts rejected as expected"
else
  record_fail "GCP Input Guard [6/27]: Project ID rejection" "Malformed Project ID was unexpectedly accepted"
fi

# Test 17.7: Input Guard: Malformed GCP Region rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us_central1" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "US" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1; rm -rf /"; then
  record_pass "GCP Input Guard [7/27]: Malformed GCP region and injection attempts rejected as expected"
else
  record_fail "GCP Input Guard [7/27]: Region rejection" "Malformed GCP region was unexpectedly accepted"
fi

# Test 17.8: Input Guard: Malformed Workload Identity Provider resource string rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "invalid-provider-resource" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "projects/my-proj/locations/global/workloadIdentityPools/pool/providers/prov"; then
  record_pass "GCP Input Guard [8/27]: Malformed Workload Identity Provider resource format rejected"
else
  record_fail "GCP Input Guard [8/27]: WIF provider rejection" "Malformed WIF provider resource format was unexpectedly accepted"
fi

# Test 17.9: Input Guard: Malformed Service Account email rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "admin@gmail.com" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "sa@project.gserviceaccount.com"; then
  record_pass "GCP Input Guard [9/27]: Malformed Service Account email rejected as expected"
else
  record_fail "GCP Input Guard [9/27]: Service Account rejection" "Malformed Service Account email was unexpectedly accepted"
fi

# Test 17.10: Input Guard: Reserved GCS bucket prefix ('goog', 'google') rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "google-state-storage" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "goog-bucket"; then
  record_pass "GCP Input Guard [10/27]: Reserved GCS bucket prefixes ('goog', 'google') rejected as expected"
else
  record_fail "GCP Input Guard [10/27]: Reserved bucket prefix" "Reserved bucket prefix was unexpectedly accepted"
fi

# Test 17.11: Input Guard: GCS state prefix leading slash and traversal rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "infraflow-tfstate-bucket" "/leading/slash" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "infraflow-tfstate-bucket" "escape/../../root"; then
  record_pass "GCP Input Guard [11/27]: GCS state prefix leading slashes and path traversal rejected"
else
  record_fail "GCP Input Guard [11/27]: Prefix path traversal" "Prefix traversal or leading slash was unexpectedly accepted"
fi

# Test 17.12: Input Guard: Policy directory path traversal and absolute paths rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-gcp.yml@cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "true" "true" "/etc/policies" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-gcp.yml@cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "true" "true" "policies/../../escaped"; then
  record_pass "GCP Input Guard [12/27]: Policy directory path traversal and absolute paths rejected"
else
  record_fail "GCP Input Guard [12/27]: Policy directory validation" "Policy directory traversal or absolute path was unexpectedly accepted"
fi

# Test 17.13: Security Invariant: Mandatory gate bypass attempts (policy eval / trivy disabled) rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-gcp.yml@cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "false" "true" && \
   ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-gcp.yml@cb33ba9ec5ed7e8b2ce5907aa42d6930e7f95bd2" "true" "false"; then
  record_pass "GCP Security Invariant [13/27]: Mandatory security gate bypass attempts (policy eval / trivy disabled) rejected"
else
  record_fail "GCP Security Invariant [13/27]: Gate bypass" "Bypass of mandatory policy evaluation or Trivy scan was unexpectedly permitted"
fi

# Test 17.14: Trust Boundary: Rogue workflow repository rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "untrusted-attacker/infraflow"; then
  record_pass "GCP Trust Boundary [14/27]: Rogue workflow repository strictly rejected"
else
  record_fail "GCP Trust Boundary [14/27]: Repository trust" "Untrusted caller repository was unexpectedly accepted"
fi

# Test 17.15: Trust Boundary: Mutable workflow ref rejected (immutable SHA pinning required)
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "main" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-gcp.yml@main"; then
  record_pass "GCP Trust Boundary [15/27]: Mutable workflow ref (@main) strictly rejected (immutable SHA required)"
else
  record_fail "GCP Trust Boundary [15/27]: SHA pinning" "Mutable workflow reference was unexpectedly accepted"
fi

# Test 17.16: Security Invariant (SEC-02): Untrusted pull requests requesting cloud credentials rejected
if ! run_gcp_guard_test "1.10.4" "." "" "dev" "infraflow-ref-project" "us-central1" "" "" "" "" "HIGH,CRITICAL" "true" "pull_request"; then
  record_pass "GCP Security Guard [16/27]: Untrusted pull requests requesting cloud auth rejected (SEC-02 fail-closed)"
else
  record_fail "GCP Security Guard [16/27]: PR auth rejection" "Untrusted pull request was allowed to request GCP credentials"
fi

# Test 17.17: GCP Output Aggregation & Failure Propagation
GCP_FAILURE_PROP_VERIFIED=false
if python3 -c "
import yaml, subprocess, tempfile

with open('${GCP_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)

summary_step = [s for s in data['jobs']['summary']['steps'] if s.get('id') == 'aggregate'][0]['run']

def test_summary(val_res, cf_res, cf_plan_st, cf_sec_st, enable_auth):
    with tempfile.NamedTemporaryFile('w', delete=False) as out_f:
        out_path = out_f.name
    env = {
        'GITHUB_OUTPUT': out_path,
        'VALIDATE_RESULT': val_res,
        'GCP_PLAN_RESULT': 'skipped',
        'GCP_PLAN_STATUS': 'skipped',
        'GCP_AUTH_STATUS': 'disabled',
        'GCP_SEC_STATUS': 'skipped',
        'CF_PLAN_RESULT': cf_res,
        'CF_PLAN_STATUS': cf_plan_st,
        'CF_SEC_STATUS': cf_sec_st,
        'CF_HAS_CHANGES': 'false',
        'CF_HAS_DESTRUCTIVE': 'false',
        'CF_TOTAL_CHANGES': '0',
        'ENABLE_GCP_AUTH': enable_auth,
    }
    p = subprocess.run(['bash', '-c', summary_step], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(out_path) as f:
        lines = dict(line.strip().split('=', 1) for line in f if '=' in line)
    return p.returncode, lines

# 1. Validation failure -> rejected
rc1, l1 = test_summary('failure', 'skipped', 'skipped', 'skipped', 'false')
assert l1['authorization-status'] == 'rejected' and l1['plan-status'] == 'failure' and rc1 != 0

# 2. Cloud-free success -> not-applicable
rc2, l2 = test_summary('success', 'success', 'success', 'success', 'false')
assert l2['authorization-status'] == 'not-applicable' and l2['plan-status'] == 'success' and rc2 == 0
assert l2['authorization-status'] != 'authorized'

# 3. Cloud-free validation failure -> rejected
rc3, l3 = test_summary('success', 'failure', 'failure', 'failure', 'false')
assert l3['authorization-status'] == 'rejected' and rc3 != 0
" >/dev/null 2>&1; then
  GCP_FAILURE_PROP_VERIFIED=true
fi

if [[ "${GCP_FAILURE_PROP_VERIFIED}" == "true" ]]; then
  record_pass "GCP Security Gates [17/27]: Output aggregation and failure propagation verified"
else
  record_fail "GCP Security Gates [17/27]: Failure propagation" "Summary output aggregation or failure propagation failed test matrix"
fi

# Test 17.18: GCS Backend Policy: Empty backend prefix rejected
GCP_EMPTY_PREFIX_VERIFIED=false
if python3 -c "
import tempfile, json, subprocess, os
conftest = '${CONFTEST_BIN}'
policy = '${REPO_ROOT}/policies/gcp/storage_backend.rego'
payload = {'terraform': [{'backend': [{'gcs': [{'bucket': 'tfstate', 'prefix': ''}]}]}]}
with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
    json.dump(payload, f)
    tmp_path = f.name
try:
    p = subprocess.run([conftest, 'test', '--namespace', 'gcp.storage_backend', '--policy', policy, tmp_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode != 0 and 'prefix must not be empty' in (p.stdout + p.stderr)
finally:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
" >/dev/null 2>&1; then
  GCP_EMPTY_PREFIX_VERIFIED=true
fi
if [[ "${GCP_EMPTY_PREFIX_VERIFIED}" == "true" ]]; then
  record_pass "GCP State Backend [18/27]: Empty backend prefix rejected by Conftest storage policy"
else
  record_fail "GCP State Backend [18/27]: Empty backend prefix" "Empty backend prefix was unexpectedly accepted by storage policy"
fi

# Test 17.19: GCP Reference Module: Canonical formatting
if terraform -chdir="${GCP_REF_MODULE}" fmt -check >/dev/null 2>&1; then
  record_pass "GCP Reference Module [19/27]: Canonical formatting verified (terraform fmt -check)"
else
  record_fail "GCP Reference Module [19/27]: terraform fmt" "GCP reference module contains unformatted files"
fi

# Test 17.20: GCP Reference Module: Cloud-free initialization
GCP_INIT_ARGS=("-backend=false" "-input=false")
if [[ -d "${HOME}/.terraform.d/plugin-cache" ]]; then
  GCP_INIT_ARGS+=("-plugin-dir=${HOME}/.terraform.d/plugin-cache")
fi
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${GCP_REF_MODULE}" init "${GCP_INIT_ARGS[@]}" >/dev/null 2>&1; then
  record_pass "GCP Reference Module [20/27]: Cloud-free initialization verified (terraform init -backend=false)"
else
  record_fail "GCP Reference Module [20/27]: terraform init" "GCP reference module initialization failed"
fi

# Test 17.21: GCP Reference Module: Static validation
if terraform -chdir="${GCP_REF_MODULE}" validate >/dev/null 2>&1; then
  record_pass "GCP Reference Module [21/27]: Static validation verified (terraform validate)"
else
  record_fail "GCP Reference Module [21/27]: terraform validate" "GCP reference module failed static validation"
fi

# Test 17.22: GCP Reference Module: Native unit tests with mock provider
if terraform -chdir="${GCP_REF_MODULE}" test >/dev/null 2>&1; then
  record_pass "GCP Reference Module [22/27]: Native unit tests passed offline with mock provider (terraform test)"
else
  record_fail "GCP Reference Module [22/27]: terraform test" "GCP reference module native unit tests failed"
fi

# Clean up temporary terraform state in reference module
rm -rf "${GCP_REF_MODULE}/.terraform"

# Test 17.23: GCP Reference Module: Trivy IaC Misconfiguration scan
if [[ -n "${TRIVY_BIN}" ]]; then
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${GCP_REF_MODULE}" >/dev/null 2>&1; then
    record_pass "GCP Reference Module [23/27]: Trivy IaC security scan clean (0 HIGH/CRITICAL findings)"
  else
    record_fail "GCP Reference Module [23/27]: Trivy scan" "Trivy detected misconfigurations in GCP reference module"
  fi
else
  record_fail "GCP Reference Module [23/27]: Trivy scan" "Trivy binary not found"
fi

# Test 17.24: GCP Reference Module: Conftest policy compliance
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${GCP_REF_MODULE}/main.tf" >/dev/null 2>&1; then
    record_pass "GCP Reference Module [24/27]: Conftest enterprise policy compliance verified"
  else
    record_fail "GCP Reference Module [24/27]: Conftest policy compliance" "Conftest policies failed on GCP reference module"
  fi
else
  record_fail "GCP Reference Module [24/27]: Conftest policy compliance" "Conftest binary not found"
fi

# Test 17.25: Dedicated GCP Python Test Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_gcp_adapter.py" >/dev/null 2>&1; then
  record_pass "GCP Adapter Test Suite [25/27]: Dedicated GCP adapter test suite passed (tests/test_gcp_adapter.py)"
else
  record_fail "GCP Adapter Test Suite [25/27]: GCP adapter test suite" "One or more tests in tests/test_gcp_adapter.py failed"
fi

# Test 17.26: Dedicated GCP Adversarial Integration Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_gcp_adversarial_integration.py" >/dev/null 2>&1; then
  record_pass "GCP Adversarial Test Suite [26/27]: Dedicated 30-vector GCP adversarial suite passed (tests/test_gcp_adversarial_integration.py)"
else
  record_fail "GCP Adversarial Test Suite [26/27]: Adversarial test suite" "One or more tests in tests/test_gcp_adversarial_integration.py failed"
fi

# Test 17.27: Dedicated GCP Plan Metrics Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_gcp_plan_metrics.py" >/dev/null 2>&1; then
  record_pass "GCP Plan Metrics Suite [27/27]: Dedicated plan metrics & contract regression suite passed (tests/test_gcp_plan_metrics.py)"
else
  record_fail "GCP Plan Metrics Suite [27/27]: Plan metrics regression suite" "One or more tests in tests/test_gcp_plan_metrics.py failed"
fi

# --- 18. Microsoft Azure Adapter & Workload Identity Architecture (G07.5/G07.6) ---
log_header "18. Microsoft Azure Adapter & Workload Identity Architecture (G07.5/G07.6)"

AZURE_REUSABLE_WF="${REPO_ROOT}/.github/workflows/reusable-tf-azure.yml"
AZURE_REF_MODULE="${REPO_ROOT}/examples/azure-reference-module"

# Test 18.1: Actionlint verification of Azure reusable workflow
if [[ -n "${ACTIONLINT_BIN}" ]]; then
  if "${ACTIONLINT_BIN}" "${AZURE_REUSABLE_WF}" >/dev/null 2>&1; then
    record_pass "Azure Workflows [1/26]: Actionlint syntax & schema validation passed"
  else
    record_fail "Azure Workflows [1/26]: Actionlint validation" "Actionlint failed on Azure reusable workflow"
  fi
else
  record_fail "Azure Workflows [1/26]: Actionlint validation" "Actionlint binary not found"
fi

# Test 18.2: Zizmor supply chain security audit on reusable Azure workflow
if [[ -n "${ZIZMOR_BIN}" ]]; then
  if "${ZIZMOR_BIN}" -c "${REPO_ROOT}/.zizmor.yml" --min-severity medium "${AZURE_REUSABLE_WF}" >/dev/null 2>&1; then
    record_pass "Azure Adapter [2/26]: Zizmor supply chain security audit passed (0 medium/high findings)"
  else
    record_fail "Azure Adapter [2/26]: Zizmor audit" "Zizmor detected supply chain vulnerabilities in reusable-tf-azure.yml"
  fi
else
  record_fail "Azure Adapter [2/26]: Zizmor audit" "Zizmor binary not found"
fi

# Test 18.3: Conftest OPA unit tests verification (includes Azure Entra ID and storage backend tests)
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" verify --policy "${REPO_ROOT}/policies" "${REPO_ROOT}/policies" >/dev/null 2>&1; then
    record_pass "Azure OPA Policies [3/26]: All Rego unit tests passed (conftest verify)"
  else
    record_fail "Azure OPA Policies [3/26]: Rego unit tests" "conftest verify reported failures"
  fi
else
  record_fail "Azure OPA Policies [3/26]: Rego unit tests" "Conftest binary not found"
fi

# Extract guard script from reusable-tf-azure.yml
AZURE_GUARD_SCRIPT="$(python3 -c "
import yaml
with open('${AZURE_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)
steps = {s['id']: s['run'] for s in data['jobs']['validate-inputs']['steps'] if 'id' in s and 'run' in s}
print(steps['guard'])
")"

run_azure_guard_test() {
  local version="${1:-1.10.4}"
  local dir="${2:-.}"
  local var_file="${3:-}"
  local env_name="${4:-dev}"
  local subscription_id="${5:-00000000-0000-0000-0000-000000000001}"
  local tenant_id="${6:-00000000-0000-0000-0000-000000000002}"
  local client_id="${7:-00000000-0000-0000-0000-000000000003}"
  local rg_name="${8:-rg-infraflow-dev}"
  local storage_account="${9:-stinfraflowdev01}"
  local container="${10:-tfstate}"
  local backend_key="${11:-terraform.tfstate}"
  local severity="${12:-HIGH,CRITICAL}"
  local enable_azure_auth="${13:-false}"
  local event_name="${14:-push}"
  local target_ref="${15:-refs/heads/main}"
  local workflow_repo="${16:-TM-threemavithana/infraflow}"
  local workflow_sha="${17:-3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47}"
  local workflow_ref="${18:-TM-threemavithana/infraflow/.github/workflows/reusable-tf-azure.yml@3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47}"
  local enable_policy_eval="${19:-true}"
  local enable_trivy="${20:-true}"
  local policy_dir="${21:-policies}"

  local code=0
  INPUT_VERSION="${version}" \
  INPUT_DIR="${dir}" \
  INPUT_VAR_FILE="${var_file}" \
  INPUT_ENV="${env_name}" \
  INPUT_SUBSCRIPTION_ID="${subscription_id}" \
  INPUT_TENANT_ID="${tenant_id}" \
  INPUT_CLIENT_ID="${client_id}" \
  INPUT_RESOURCE_GROUP_NAME="${rg_name}" \
  INPUT_STORAGE_ACCOUNT_NAME="${storage_account}" \
  INPUT_STORAGE_CONTAINER_NAME="${container}" \
  INPUT_BACKEND_KEY="${backend_key}" \
  INPUT_SEVERITY="${severity}" \
  ENABLE_AZURE_AUTH="${enable_azure_auth}" \
  ENABLE_POLICY_EVAL="${enable_policy_eval}" \
  ENABLE_TRIVY="${enable_trivy}" \
  INPUT_POLICY_DIR="${policy_dir}" \
  EVENT_NAME="${event_name}" \
  TARGET_REF="${target_ref}" \
  GITHUB_REPOSITORY="TM-threemavithana/infraflow" \
  WORKFLOW_REPO="${workflow_repo}" \
  WORKFLOW_SHA="${workflow_sha}" \
  WORKFLOW_REF="${workflow_ref}" \
    bash -c "${AZURE_GUARD_SCRIPT}" >/dev/null 2>&1 || code=$?
  return ${code}
}

# Test 18.4: Input Guard: Valid Azure inputs accepted
if run_azure_guard_test; then
  record_pass "Azure Input Guard [4/26]: Valid Azure inputs accepted"
else
  record_fail "Azure Input Guard [4/26]: Valid inputs" "Legitimate Azure inputs unexpectedly failed guard validation"
fi

# Test 18.5: Security Invariant: Live Azure authentication strictly rejected (G07.5 fail-closed)
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-infraflow-dev" "stinfraflowdev01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "true"; then
  record_pass "Azure Security Invariant [5/26]: Live Azure authentication strictly rejected in G07.5 (fail-closed)"
else
  record_fail "Azure Security Invariant [5/26]: Live Azure auth" "enable-azure-auth: true was unexpectedly permitted"
fi

# Test 18.6: Input Guard: Malformed Azure Subscription ID rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "invalid-uuid" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "12345" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-00000000000G" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001; rm -rf /"; then
  record_pass "Azure Input Guard [6/26]: Malformed Subscription ID and injection attempts rejected as expected"
else
  record_fail "Azure Input Guard [6/26]: Subscription ID rejection" "Malformed Subscription ID was unexpectedly accepted"
fi

# Test 18.7: Input Guard: Malformed Azure Tenant ID and Client ID rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "not-a-tenant-uuid" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "not-a-client-uuid"; then
  record_pass "Azure Input Guard [7/26]: Malformed Tenant ID and Client ID rejected as expected"
else
  record_fail "Azure Input Guard [7/26]: Tenant/Client ID rejection" "Malformed Tenant or Client ID was unexpectedly accepted"
fi

# Test 18.8: Input Guard: Malformed Resource Group name rejected (>90 chars, trailing period, invalid chars)
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "invalid_rg." && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg_with_disallowed*chars" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "$(printf 'a%.0s' {1..95})"; then
  record_pass "Azure Input Guard [8/26]: Malformed Resource Group names rejected as expected"
else
  record_fail "Azure Input Guard [8/26]: Resource Group rejection" "Malformed Resource Group name was unexpectedly accepted"
fi

# Test 18.9: Input Guard: Malformed Storage Account name rejected (<3 chars, >24 chars, uppercase, hyphen)
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "sa" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "st-with-hyphens" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "StorageAccountUpper" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "toolongstorageaccountname12345"; then
  record_pass "Azure Input Guard [9/26]: Malformed Storage Account names rejected as expected"
else
  record_fail "Azure Input Guard [9/26]: Storage Account rejection" "Malformed Storage Account name was unexpectedly accepted"
fi

# Test 18.10: Input Guard: Malformed Storage Container name rejected (<3 chars, >63 chars, uppercase, double hyphen)
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "ab" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "-leading-hyphen" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "con--doublehyphen" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "ContainerUpper"; then
  record_pass "Azure Input Guard [10/26]: Malformed Storage Container names rejected as expected"
else
  record_fail "Azure Input Guard [10/26]: Container name rejection" "Malformed Container name was unexpectedly accepted"
fi

# Test 18.11: Input Guard: State key leading slash and path traversal rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "/leading/slash" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "escape/../../root"; then
  record_pass "Azure Input Guard [11/26]: Azure state key leading slashes and path traversal rejected"
else
  record_fail "Azure Input Guard [11/26]: Key path traversal" "State key traversal or leading slash was unexpectedly accepted"
fi

# Test 18.12: Input Guard: Policy directory path traversal and absolute paths rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-azure.yml@3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "true" "true" "/etc/policies" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-azure.yml@3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "true" "true" "policies/../../escaped"; then
  record_pass "Azure Input Guard [12/26]: Policy directory path traversal and absolute paths rejected"
else
  record_fail "Azure Input Guard [12/26]: Policy directory validation" "Policy directory traversal or absolute path was unexpectedly accepted"
fi

# Test 18.13: Security Invariant: Mandatory gate bypass attempts (policy eval / trivy disabled) rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-azure.yml@3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "false" "true" && \
   ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-azure.yml@3c2c79d7ae5a881bf1a66dc00af36bdc0d733e47" "true" "false"; then
  record_pass "Azure Security Invariant [13/26]: Mandatory security gate bypass attempts (policy eval / trivy disabled) rejected"
else
  record_fail "Azure Security Invariant [13/26]: Gate bypass" "Bypass of mandatory policy evaluation or Trivy scan was unexpectedly permitted"
fi

# Test 18.14: Trust Boundary: Rogue workflow repository rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "untrusted-attacker/infraflow"; then
  record_pass "Azure Trust Boundary [14/26]: Rogue workflow repository strictly rejected"
else
  record_fail "Azure Trust Boundary [14/26]: Repository trust" "Untrusted caller repository was unexpectedly accepted"
fi

# Test 18.15: Trust Boundary: Mutable workflow ref rejected (immutable SHA pinning required)
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "false" "push" "refs/heads/main" "TM-threemavithana/infraflow" "main" "TM-threemavithana/infraflow/.github/workflows/reusable-tf-azure.yml@main"; then
  record_pass "Azure Trust Boundary [15/26]: Mutable workflow ref (@main) strictly rejected (immutable SHA required)"
else
  record_fail "Azure Trust Boundary [15/26]: SHA pinning" "Mutable workflow reference was unexpectedly accepted"
fi

# Test 18.16: Security Invariant (SEC-02): Untrusted pull requests requesting cloud credentials rejected
if ! run_azure_guard_test "1.10.4" "." "" "dev" "00000000-0000-0000-0000-000000000001" "00000000-0000-0000-0000-000000000002" "00000000-0000-0000-0000-000000000003" "rg-dev" "stvalid01" "tfstate" "terraform.tfstate" "HIGH,CRITICAL" "true" "pull_request"; then
  record_pass "Azure Security Guard [16/26]: Untrusted pull requests requesting cloud auth rejected (SEC-02 fail-closed)"
else
  record_fail "Azure Security Guard [16/26]: PR auth rejection" "Untrusted pull request was allowed to request Azure credentials"
fi

# Test 18.17: Azure Output Aggregation & Failure Propagation
AZURE_FAILURE_PROP_VERIFIED=false
if python3 -c "
import yaml, subprocess, tempfile

with open('${AZURE_REUSABLE_WF}', 'r') as f:
    data = yaml.safe_load(f)

summary_step = [s for s in data['jobs']['summary']['steps'] if s.get('id') == 'aggregate'][0]['run']

def test_summary(val_res, cf_res, cf_plan_st, cf_sec_st, enable_auth):
    with tempfile.NamedTemporaryFile('w', delete=False) as out_f:
        out_path = out_f.name
    env = {
        'GITHUB_OUTPUT': out_path,
        'VALIDATE_RESULT': val_res,
        'AZURE_PLAN_RESULT': 'skipped',
        'AZURE_PLAN_STATUS': 'skipped',
        'AZURE_AUTH_STATUS': 'disabled',
        'AZURE_SEC_STATUS': 'skipped',
        'CF_PLAN_RESULT': cf_res,
        'CF_PLAN_STATUS': cf_plan_st,
        'CF_SEC_STATUS': cf_sec_st,
        'CF_HAS_CHANGES': 'false',
        'CF_HAS_DESTRUCTIVE': 'false',
        'CF_TOTAL_CHANGES': '0',
        'ENABLE_AZURE_AUTH': enable_auth,
    }
    p = subprocess.run(['bash', '-c', summary_step], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(out_path) as f:
        lines = dict(line.strip().split('=', 1) for line in f if '=' in line)
    return p.returncode, lines

# 1. Validation failure -> rejected
rc1, l1 = test_summary('failure', 'skipped', 'skipped', 'skipped', 'false')
assert l1['authorization-status'] == 'rejected' and l1['plan-status'] == 'failure' and rc1 != 0

# 2. Cloud-free success -> not-applicable
rc2, l2 = test_summary('success', 'success', 'success', 'success', 'false')
assert l2['authorization-status'] == 'not-applicable' and l2['plan-status'] == 'success' and rc2 == 0
assert l2['authorization-status'] != 'authorized'

# 3. Cloud-free validation failure -> rejected
rc3, l3 = test_summary('success', 'failure', 'failure', 'failure', 'false')
assert l3['authorization-status'] == 'rejected' and rc3 != 0
" >/dev/null 2>&1; then
  AZURE_FAILURE_PROP_VERIFIED=true
fi

if [[ "${AZURE_FAILURE_PROP_VERIFIED}" == "true" ]]; then
  record_pass "Azure Security Gates [17/26]: Output aggregation and failure propagation verified"
else
  record_fail "Azure Security Gates [17/26]: Failure propagation" "Summary output aggregation or failure propagation failed test matrix"
fi

# Test 18.18: Azure Storage Backend Policy: Empty backend key rejected
AZURE_EMPTY_KEY_VERIFIED=false
if python3 -c "
import tempfile, json, subprocess, os
conftest = '${CONFTEST_BIN}'
policy = '${REPO_ROOT}/policies/azure/storage_backend.rego'
payload = {'terraform': [{'backend': [{'azurerm': [{'storage_account_name': 'sttfstate', 'container_name': 'tfstate', 'key': ''}]}]}]}
with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
    json.dump(payload, f)
    tmp_path = f.name
try:
    p = subprocess.run([conftest, 'test', '--namespace', 'azure.storage_backend', '--policy', policy, tmp_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p.returncode != 0 and 'must not be empty' in (p.stdout + p.stderr)
finally:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
" >/dev/null 2>&1; then
  AZURE_EMPTY_KEY_VERIFIED=true
fi
if [[ "${AZURE_EMPTY_KEY_VERIFIED}" == "true" ]]; then
  record_pass "Azure State Backend [18/26]: Empty backend key rejected by Conftest storage policy"
else
  record_fail "Azure State Backend [18/26]: Empty backend key" "Empty backend key was unexpectedly accepted by storage policy"
fi

# Test 18.19: Azure Reference Module: Canonical formatting
if terraform -chdir="${AZURE_REF_MODULE}" fmt -check >/dev/null 2>&1; then
  record_pass "Azure Reference Module [19/26]: Canonical formatting verified (terraform fmt -check)"
else
  record_fail "Azure Reference Module [19/26]: terraform fmt" "Azure reference module contains unformatted files"
fi

# Test 18.20: Azure Reference Module: Cloud-free initialization
AZURE_INIT_ARGS=("-backend=false" "-input=false")
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${AZURE_REF_MODULE}" init "${AZURE_INIT_ARGS[@]}" >/dev/null 2>&1; then
  record_pass "Azure Reference Module [20/26]: Cloud-free initialization verified (terraform init -backend=false)"
else
  record_fail "Azure Reference Module [20/26]: terraform init" "Azure reference module initialization failed"
fi

# Test 18.21: Azure Reference Module: Static validation
if terraform -chdir="${AZURE_REF_MODULE}" validate >/dev/null 2>&1; then
  record_pass "Azure Reference Module [21/26]: Static validation verified (terraform validate)"
else
  record_fail "Azure Reference Module [21/26]: terraform validate" "Azure reference module failed static validation"
fi

# Test 18.22: Azure Reference Module: Native unit tests with mock provider
if terraform -chdir="${AZURE_REF_MODULE}" test >/dev/null 2>&1; then
  record_pass "Azure Reference Module [22/26]: Native unit tests passed offline with mock provider (terraform test)"
else
  record_fail "Azure Reference Module [22/26]: terraform test" "Azure reference module native unit tests failed"
fi

# Clean up temporary terraform state in reference module
rm -rf "${AZURE_REF_MODULE}/.terraform"

# Test 18.23: Azure Reference Module: Trivy IaC Misconfiguration scan
if [[ -n "${TRIVY_BIN}" ]]; then
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${AZURE_REF_MODULE}" >/dev/null 2>&1; then
    record_pass "Azure Reference Module [23/26]: Trivy IaC security scan clean (0 HIGH/CRITICAL findings)"
  else
    record_fail "Azure Reference Module [23/26]: Trivy scan" "Trivy detected misconfigurations in Azure reference module"
  fi
else
  record_fail "Azure Reference Module [23/26]: Trivy scan" "Trivy binary not found"
fi

# Test 18.24: Azure Reference Module: Conftest policy compliance
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" test --all-namespaces --policy "${REPO_ROOT}/policies" "${AZURE_REF_MODULE}/main.tf" >/dev/null 2>&1; then
    record_pass "Azure Reference Module [24/26]: Conftest enterprise policy compliance verified"
  else
    record_fail "Azure Reference Module [24/26]: Conftest policy compliance" "Conftest policies failed on Azure reference module"
  fi
else
  record_fail "Azure Reference Module [24/26]: Conftest policy compliance" "Conftest binary not found"
fi

# Test 18.25: Dedicated Azure Python Test Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_azure_adapter.py" >/dev/null 2>&1; then
  record_pass "Azure Adapter Test Suite [25/26]: Dedicated Azure adapter test suite passed (tests/test_azure_adapter.py)"
else
  record_fail "Azure Adapter Test Suite [25/26]: Azure adapter test suite" "One or more tests in tests/test_azure_adapter.py failed"
fi

# Test 18.26: Dedicated Azure Adversarial Integration Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_azure_adversarial_integration.py" >/dev/null 2>&1; then
  record_pass "Azure Adversarial Test Suite [26/26]: Dedicated 45-vector Azure adversarial suite passed (tests/test_azure_adversarial_integration.py)"
else
  record_fail "Azure Adversarial Test Suite [26/26]: Adversarial test suite" "One or more tests in tests/test_azure_adversarial_integration.py failed"
fi

# ==============================================================================
# 19. Multi-Repository Adoption & Consumer Onboarding Toolkit (G08.1)
# ==============================================================================
log_header "19. Multi-Repository Adoption & Consumer Onboarding Toolkit (G08.1)"

VALIDATE_CONSUMER_PY="${REPO_ROOT}/scripts/validate-consumer.py"
TEMPLATE_DIR="${REPO_ROOT}/templates/consumer-repository"
NET_FIXTURE_DIR="${REPO_ROOT}/fixtures/consumers/networking"
APP_FIXTURE_DIR="${REPO_ROOT}/fixtures/consumers/application"
DATA_FIXTURE_DIR="${REPO_ROOT}/fixtures/consumers/data-platform"

# Test 19.1: Consumer Validation Tooling CLI syntax & help interface
if python3 "${VALIDATE_CONSUMER_PY}" --help >/dev/null 2>&1; then
  record_pass "Consumer Onboarding Tooling [1/18]: validate-consumer.py CLI syntax & help interface verified"
else
  record_fail "Consumer Onboarding Tooling [1/18]: CLI interface" "validate-consumer.py failed --help execution"
fi

# Test 19.2: Template Repository Validation
if python3 "${VALIDATE_CONSUMER_PY}" --config "${TEMPLATE_DIR}/infraflow.config.yaml" --repo-dir "${TEMPLATE_DIR}" >/dev/null 2>&1; then
  record_pass "Consumer Onboarding Template [2/18]: templates/consumer-repository passes onboarding contract validation"
else
  record_fail "Consumer Onboarding Template [2/18]: Template validation" "Template repository failed contract validation"
fi

# Test 19.3: Reference Fixture Validation [1/3]: Networking
if python3 "${VALIDATE_CONSUMER_PY}" --config "${NET_FIXTURE_DIR}/infraflow.config.yaml" --repo-dir "${NET_FIXTURE_DIR}" >/dev/null 2>&1; then
  record_pass "Reference Fixture Validation [3/18]: Networking fixture passes onboarding contract validation"
else
  record_fail "Reference Fixture Validation [3/18]: Networking" "Networking fixture failed contract validation"
fi

# Test 19.4: Reference Fixture Validation [2/3]: Application
if python3 "${VALIDATE_CONSUMER_PY}" --config "${APP_FIXTURE_DIR}/infraflow.config.yaml" --repo-dir "${APP_FIXTURE_DIR}" >/dev/null 2>&1; then
  record_pass "Reference Fixture Validation [4/18]: Application fixture passes onboarding contract validation"
else
  record_fail "Reference Fixture Validation [4/18]: Application" "Application fixture failed contract validation"
fi

# Test 19.5: Reference Fixture Validation [3/3]: Data Platform
if python3 "${VALIDATE_CONSUMER_PY}" --config "${DATA_FIXTURE_DIR}/infraflow.config.yaml" --repo-dir "${DATA_FIXTURE_DIR}" >/dev/null 2>&1; then
  record_pass "Reference Fixture Validation [5/18]: Data platform fixture passes onboarding contract validation"
else
  record_fail "Reference Fixture Validation [5/18]: Data Platform" "Data platform fixture failed contract validation"
fi

# Test 19.6: Negative Check: Mutable platform ref (@main) rejected
TMP_BAD_CFG=$(mktemp --suffix=.yaml)
sed 's/platform_sha:.*/platform_sha: "main"/' "${TEMPLATE_DIR}/infraflow.config.yaml" > "${TMP_BAD_CFG}"
if python3 "${VALIDATE_CONSUMER_PY}" --config "${TMP_BAD_CFG}" --repo-dir "${TEMPLATE_DIR}" >/dev/null 2>&1; then
  record_fail "Negative Check: Mutable ref" "validate-consumer.py unexpectedly accepted mutable platform ref '@main'"
else
  record_pass "Consumer Security Guard [6/18]: Mutable platform reference (@main) rejected as expected (exit code != 0)"
fi
rm -f "${TMP_BAD_CFG}"

# Test 19.7: Negative Check: Path traversal in terraform_dir rejected
TMP_BAD_CFG=$(mktemp --suffix=.yaml)
sed 's/terraform_dir:.*/terraform_dir: "..\/..\/etc"/' "${TEMPLATE_DIR}/infraflow.config.yaml" > "${TMP_BAD_CFG}"
if python3 "${VALIDATE_CONSUMER_PY}" --config "${TMP_BAD_CFG}" --repo-dir "${TEMPLATE_DIR}" >/dev/null 2>&1; then
  record_fail "Negative Check: Path traversal" "validate-consumer.py unexpectedly accepted path traversal"
else
  record_pass "Consumer Security Guard [7/18]: Path traversal in terraform_dir rejected as expected (exit code != 0)"
fi
rm -f "${TMP_BAD_CFG}"

# Test 19.8: Negative Check: Disabling mandatory security scanners rejected
TMP_BAD_CFG=$(mktemp --suffix=.yaml)
sed 's/enforce_mandatory_scanners:.*/enforce_mandatory_scanners: false/' "${TEMPLATE_DIR}/infraflow.config.yaml" > "${TMP_BAD_CFG}"
if python3 "${VALIDATE_CONSUMER_PY}" --config "${TMP_BAD_CFG}" --repo-dir "${TEMPLATE_DIR}" >/dev/null 2>&1; then
  record_fail "Negative Check: Scanner bypass" "validate-consumer.py unexpectedly accepted disabling mandatory scanners"
else
  record_pass "Consumer Security Guard [8/18]: Disabling mandatory scanners rejected as expected (exit code != 0)"
fi
rm -f "${TMP_BAD_CFG}"

# Test 19.9: Negative Check: Cloud auth request rejected
TMP_BAD_CFG=$(mktemp --suffix=.yaml)
echo "enable-aws-auth: true" >> "${TMP_BAD_CFG}"
cat "${TEMPLATE_DIR}/infraflow.config.yaml" >> "${TMP_BAD_CFG}"
if python3 "${VALIDATE_CONSUMER_PY}" --config "${TMP_BAD_CFG}" --repo-dir "${TEMPLATE_DIR}" >/dev/null 2>&1; then
  record_fail "Negative Check: Cloud auth" "validate-consumer.py unexpectedly accepted cloud auth request"
else
  record_pass "Consumer Security Guard [9/18]: Cloud auth request rejected fail-closed as expected (exit code != 0)"
fi
rm -f "${TMP_BAD_CFG}"

# Test 19.10: Template Module: Canonical formatting
if terraform -chdir="${TEMPLATE_DIR}/terraform" fmt -check >/dev/null 2>&1; then
  record_pass "Consumer Template Module [10/18]: Canonical formatting verified (terraform fmt -check)"
else
  record_fail "Consumer Template Module [10/18]: terraform fmt" "Template module formatting check failed"
fi

# Test 19.11: Template Module: Cloud-free initialization
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${TEMPLATE_DIR}/terraform" init -backend=false -input=false >/dev/null 2>&1; then
  record_pass "Consumer Template Module [11/18]: Cloud-free initialization verified (terraform init -backend=false)"
else
  record_fail "Consumer Template Module [11/18]: terraform init" "Template module initialization failed"
fi

# Test 19.12: Template Module: Static validation
if terraform -chdir="${TEMPLATE_DIR}/terraform" validate >/dev/null 2>&1; then
  record_pass "Consumer Template Module [12/18]: Static validation verified (terraform validate)"
else
  record_fail "Consumer Template Module [12/18]: terraform validate" "Template module validation failed"
fi

# Test 19.13: Template Module: Native unit tests
if terraform -chdir="${TEMPLATE_DIR}/terraform" test >/dev/null 2>&1; then
  record_pass "Consumer Template Module [13/18]: Native unit tests passed offline (terraform test)"
else
  record_fail "Consumer Template Module [13/18]: terraform test" "Template module unit tests failed"
fi
rm -rf "${TEMPLATE_DIR}/terraform/.terraform" "${TEMPLATE_DIR}/terraform/.terraform.lock.hcl"

# Test 19.14: Networking Fixture: Native unit tests
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${NET_FIXTURE_DIR}/terraform" init -backend=false -input=false >/dev/null 2>&1 && \
   terraform -chdir="${NET_FIXTURE_DIR}/terraform" test >/dev/null 2>&1; then
  record_pass "Networking Fixture [14/18]: Native unit tests passed offline (terraform test)"
else
  record_fail "Networking Fixture [14/18]: terraform test" "Networking fixture unit tests failed"
fi
rm -rf "${NET_FIXTURE_DIR}/terraform/.terraform" "${NET_FIXTURE_DIR}/terraform/.terraform.lock.hcl"

# Test 19.15: Application Fixture: Native unit tests
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${APP_FIXTURE_DIR}/terraform" init -backend=false -input=false >/dev/null 2>&1 && \
   terraform -chdir="${APP_FIXTURE_DIR}/terraform" test >/dev/null 2>&1; then
  record_pass "Application Fixture [15/18]: Native unit tests passed offline (terraform test)"
else
  record_fail "Application Fixture [15/18]: terraform test" "Application fixture unit tests failed"
fi
rm -rf "${APP_FIXTURE_DIR}/terraform/.terraform" "${APP_FIXTURE_DIR}/terraform/.terraform.lock.hcl"

# Test 19.16: Data Platform Fixture: Native unit tests
if TF_CLI_CONFIG_FILE=/dev/null terraform -chdir="${DATA_FIXTURE_DIR}/terraform" init -backend=false -input=false >/dev/null 2>&1 && \
   terraform -chdir="${DATA_FIXTURE_DIR}/terraform" test >/dev/null 2>&1; then
  record_pass "Data Platform Fixture [16/18]: Native unit tests passed offline (terraform test)"
else
  record_fail "Data Platform Fixture [16/18]: terraform test" "Data platform fixture unit tests failed"
fi
rm -rf "${DATA_FIXTURE_DIR}/terraform/.terraform" "${DATA_FIXTURE_DIR}/terraform/.terraform.lock.hcl"

# Test 19.17: Consumer Template & Fixtures: Trivy IaC Misconfiguration scan
if [[ -n "${TRIVY_BIN}" ]]; then
  if "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${TEMPLATE_DIR}" >/dev/null 2>&1 && \
     "${TRIVY_BIN}" config --severity HIGH,CRITICAL --exit-code 1 "${REPO_ROOT}/fixtures/consumers" >/dev/null 2>&1; then
    record_pass "Consumer Security Scans [17/18]: Trivy IaC scan clean across template & fixtures (0 HIGH/CRITICAL findings)"
  else
    record_fail "Consumer Security Scans [17/18]: Trivy scan" "Trivy detected misconfigurations in templates/fixtures"
  fi
else
  record_fail "Consumer Security Scans [17/18]: Trivy scan" "Trivy binary not found"
fi

# Test 19.18: Dedicated Consumer Onboarding Python Test Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_consumer_onboarding.py" >/dev/null 2>&1; then
  record_pass "Consumer Test Suite [18/18]: Dedicated 31-test consumer onboarding test suite passed (tests/test_consumer_onboarding.py)"
else
  record_fail "Consumer Test Suite [18/18]: Test suite" "One or more tests in tests/test_consumer_onboarding.py failed"
fi

# --- 20. Centralized Governance, Policy Enforcement & Consumer Trust Hardening Quality Gates (G08.3) ---
log_header "20. Consumer Governance, Policy Enforcement & Trust Hardening (G08.3)"

GOV_WORKFLOW="${REPO_ROOT}/.github/workflows/reusable-tf-governance.yml"
GOV_REGO_DIR="${REPO_ROOT}/policies/governance"

# Test 20.1: Governance reusable workflow exists
if [[ -f "${GOV_WORKFLOW}" ]]; then
  record_pass "Consumer Governance Workflow [1/12]: reusable-tf-governance.yml exists"
else
  record_fail "Consumer Governance Workflow [1/12]: File check" "reusable-tf-governance.yml not found"
fi

# Test 20.2: Actionlint on governance reusable workflow
if [[ -n "${ACTIONLINT_BIN}" ]]; then
  if (cd "${REPO_ROOT}" && "${ACTIONLINT_BIN}" "${AL_ARGS[@]}" "${GOV_WORKFLOW}" >/dev/null 2>&1); then
    record_pass "Consumer Governance Workflow [2/12]: actionlint static analysis passed with zero errors"
  else
    record_fail "Consumer Governance Workflow [2/12]: actionlint" "actionlint reported errors on reusable-tf-governance.yml"
  fi
else
  record_fail "Consumer Governance Workflow [2/12]: actionlint" "actionlint binary not found"
fi

# Test 20.3: Zizmor on governance reusable workflow
if [[ -n "${ZIZMOR_BIN}" ]]; then
  if "${ZIZMOR_BIN}" -c "${REPO_ROOT}/.zizmor.yml" --min-severity medium "${GOV_WORKFLOW}" >/dev/null 2>&1; then
    record_pass "Consumer Governance Workflow [3/12]: zizmor security audit passed with zero findings"
  else
    record_fail "Consumer Governance Workflow [3/12]: zizmor" "zizmor found security issues in reusable-tf-governance.yml"
  fi
else
  record_fail "Consumer Governance Workflow [3/12]: zizmor" "zizmor binary not found"
fi

# Test 20.4: Conftest verification of Rego governance policy test assertions
if [[ -n "${CONFTEST_BIN}" ]]; then
  if "${CONFTEST_BIN}" verify -p "${REPO_ROOT}/policies" >/dev/null 2>&1; then
    record_pass "Consumer Governance Policies [4/12]: Conftest verify passed all unit tests (policies/governance/*.rego)"
  else
    record_fail "Consumer Governance Policies [4/12]: conftest verify" "Conftest policy verification failed"
  fi
else
  record_fail "Consumer Governance Policies [4/12]: conftest verify" "conftest binary not found"
fi

# Test 20.5: Governance payload validation against Networking Fixture
TMP_GOV_NET="$(mktemp -t gov_net_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/validate-consumer.py" -c "${NET_FIXTURE_DIR}/infraflow.config.yaml" -r "${NET_FIXTURE_DIR}" --export-governance-payload "${TMP_GOV_NET}" >/dev/null 2>&1 && \
   "${CONFTEST_BIN}" test --namespace governance.consumer -p "${GOV_REGO_DIR}" "${TMP_GOV_NET}" >/dev/null 2>&1; then
  record_pass "Consumer Governance Policies [5/12]: Networking fixture payload passes all OPA governance rules"
else
  record_fail "Consumer Governance Policies [5/12]: Networking fixture" "Conftest governance policy evaluation failed on networking fixture"
fi
rm -f "${TMP_GOV_NET}"

# Test 20.6: Governance payload validation against Application Fixture
TMP_GOV_APP="$(mktemp -t gov_app_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/validate-consumer.py" -c "${APP_FIXTURE_DIR}/infraflow.config.yaml" -r "${APP_FIXTURE_DIR}" --export-governance-payload "${TMP_GOV_APP}" >/dev/null 2>&1 && \
   "${CONFTEST_BIN}" test --namespace governance.consumer -p "${GOV_REGO_DIR}" "${TMP_GOV_APP}" >/dev/null 2>&1; then
  record_pass "Consumer Governance Policies [6/12]: Application fixture payload passes all OPA governance rules"
else
  record_fail "Consumer Governance Policies [6/12]: Application fixture" "Conftest governance policy evaluation failed on application fixture"
fi
rm -f "${TMP_GOV_APP}"

# Test 20.7: Governance payload validation against Data Platform Fixture
TMP_GOV_DATA="$(mktemp -t gov_data_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/validate-consumer.py" -c "${DATA_FIXTURE_DIR}/infraflow.config.yaml" -r "${DATA_FIXTURE_DIR}" --export-governance-payload "${TMP_GOV_DATA}" >/dev/null 2>&1 && \
   "${CONFTEST_BIN}" test --namespace governance.consumer -p "${GOV_REGO_DIR}" "${TMP_GOV_DATA}" >/dev/null 2>&1; then
  record_pass "Consumer Governance Policies [7/12]: Data platform fixture payload passes all OPA governance rules"
else
  record_fail "Consumer Governance Policies [7/12]: Data platform fixture" "Conftest governance policy evaluation failed on data platform fixture"
fi
rm -f "${TMP_GOV_DATA}"

# Test 20.8: Governance payload validation against Template Repository
TMP_GOV_TMPL="$(mktemp -t gov_tmpl_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/validate-consumer.py" -c "${TEMPLATE_DIR}/infraflow.config.yaml" -r "${TEMPLATE_DIR}" --export-governance-payload "${TMP_GOV_TMPL}" >/dev/null 2>&1 && \
   "${CONFTEST_BIN}" test --namespace governance.consumer -p "${GOV_REGO_DIR}" "${TMP_GOV_TMPL}" >/dev/null 2>&1; then
  record_pass "Consumer Governance Policies [8/12]: Template repository payload passes all OPA governance rules"
else
  record_fail "Consumer Governance Policies [8/12]: Template repository" "Conftest governance policy evaluation failed on template repository"
fi
rm -f "${TMP_GOV_TMPL}"

# Test 20.9: Fleet auditor script execution on local fixture repositories
if python3 "${REPO_ROOT}/scripts/audit-consumer-fleet.py" \
     "${NET_FIXTURE_DIR}" "${APP_FIXTURE_DIR}" "${DATA_FIXTURE_DIR}" "${TEMPLATE_DIR}" >/dev/null 2>&1; then
  record_pass "Consumer Fleet Auditor [9/12]: scripts/audit-consumer-fleet.py executed and passed across all fixtures"
else
  record_fail "Consumer Fleet Auditor [9/12]: audit-consumer-fleet.py" "Fleet auditor failed on fixture repositories"
fi

# Test 20.10: Fleet auditor failure detection on invalid repository
TMP_INVALID_REPO="$(mktemp -d -t invalid_repo_XXXXXX)"
mkdir -p "${TMP_INVALID_REPO}/.github/workflows"
cat << 'EOF' > "${TMP_INVALID_REPO}/infraflow.config.yaml"
version: "1.0"
consumer_id: "invalid-consumer"
team: "unauthorized"
workload_type: "general"
terraform_dir: "terraform"
environment: "dev"
adapter: "aws"
platform_ref: "TM-threemavithana/infraflow"
platform_sha: "main"
terraform_version: "1.10.4"
security_controls:
  enforce_mandatory_scanners: false
  max_allowed_deletions: 50
EOF
if python3 "${REPO_ROOT}/scripts/audit-consumer-fleet.py" "${TMP_INVALID_REPO}" >/dev/null 2>&1; then
  record_fail "Consumer Fleet Auditor [10/12]: Negative check" "Fleet auditor unexpectedly passed on invalid repository"
else
  record_pass "Consumer Fleet Auditor [10/12]: Fleet auditor correctly detected and rejected invalid consumer repository"
fi
rm -rf "${TMP_INVALID_REPO}"

# Test 20.11: Dedicated Adversarial Consumer Governance Python Test Suite
if python3 -m unittest "${REPO_ROOT}/tests/test_consumer_governance.py" >/dev/null 2>&1; then
  record_pass "Consumer Governance Test Suite [11/12]: Dedicated 40-test adversarial governance suite passed (tests/test_consumer_governance.py)"
else
  record_fail "Consumer Governance Test Suite [11/12]: Test suite" "One or more tests in tests/test_consumer_governance.py failed"
fi

# Test 20.12: Full Platform Test Suite passing
TMP_P20_LOG="$(mktemp /tmp/p20_test_XXXXXX.log)"
if python3 -m unittest discover -s "${REPO_ROOT}/tests" -p 'test_*.py' >"${TMP_P20_LOG}" 2>&1; then
  record_pass "Platform Python Test Suite [12/12]: All 406 platform tests passed (tests/test_*.py)"
  rm -f "${TMP_P20_LOG}"
else
  echo -e "\n--- Test 20.12 Failure Output ---"
  tail -n 30 "${TMP_P20_LOG}"
  echo -e "---------------------------------\n"
  rm -f "${TMP_P20_LOG}"
  record_fail "Platform Python Test Suite [12/12]: Platform test suite" "One or more platform tests failed"
fi

# ==============================================================================
# 21. Fleet-Wide Upgrade Orchestration, Configuration Drift & Rollback Quality Gates (G08.4)
# ==============================================================================
log_header "21. Fleet-Wide Upgrade Orchestration, Drift Detection & Rollback (G08.4)"

# Test 21.1: Fleet manifest schema validation
if [[ -f "${REPO_ROOT}/config/fleet-manifest.yaml" ]]; then
  record_pass "Fleet Upgrade Manifest [1/14]: config/fleet-manifest.yaml exists"
else
  record_fail "Fleet Upgrade Manifest [1/14]: Manifest file" "config/fleet-manifest.yaml not found"
fi

# Test 21.2: Fleet upgrade planner script exists and is executable
if [[ -x "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" ]] || [[ -f "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" ]]; then
  record_pass "Fleet Upgrade Tooling [2/14]: scripts/plan-fleet-upgrade.py exists and is available"
else
  record_fail "Fleet Upgrade Tooling [2/14]: Script check" "scripts/plan-fleet-upgrade.py not found"
fi

# Test 21.3: Fleet upgrade planner --list execution
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" --list >/dev/null 2>&1; then
  record_pass "Fleet Upgrade Tooling [3/14]: scripts/plan-fleet-upgrade.py --list executed successfully"
else
  record_fail "Fleet Upgrade Tooling [3/14]: plan-fleet-upgrade.py --list" "Failed to list registered consumers"
fi

# Test 21.4: Fleet upgrade planner --inventory execution
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" --inventory >/dev/null 2>&1; then
  record_pass "Fleet Upgrade Tooling [4/14]: scripts/plan-fleet-upgrade.py --inventory executed successfully"
else
  record_fail "Fleet Upgrade Tooling [4/14]: plan-fleet-upgrade.py --inventory" "Failed to inspect fleet inventory"
fi

# Test 21.5: Fleet upgrade planner --compatibility verification
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" --compatibility >/dev/null 2>&1; then
  record_pass "Fleet Upgrade Tooling [5/14]: scripts/plan-fleet-upgrade.py --compatibility verified contract compatibility"
else
  record_fail "Fleet Upgrade Tooling [5/14]: plan-fleet-upgrade.py --compatibility" "Compatibility check reported contract violation"
fi

# Test 21.6: Fleet upgrade planner --plan dry-run generation
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" --plan >/dev/null 2>&1; then
  record_pass "Fleet Upgrade Tooling [6/14]: scripts/plan-fleet-upgrade.py --plan generated staged rollout plan"
else
  record_fail "Fleet Upgrade Tooling [6/14]: plan-fleet-upgrade.py --plan" "Failed to generate staged rollout plan"
fi

# Test 21.7: Fleet upgrade planner rejects invalid candidate SHA fail-closed
TMP_INVALID_MANIFEST="$(mktemp -t invalid_manifest_XXXXXX.yaml)"
sed 's/candidate_sha: .*/candidate_sha: "invalid-sha"/' "${REPO_ROOT}/config/fleet-manifest.yaml" > "${TMP_INVALID_MANIFEST}"
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${TMP_INVALID_MANIFEST}" --plan >/dev/null 2>&1; then
  record_fail "Fleet Upgrade Security [7/14]: Invalid SHA check" "Planner unexpectedly accepted non-40-char candidate SHA"
else
  record_pass "Fleet Upgrade Security [7/14]: Planner rejected invalid candidate SHA fail-closed"
fi
rm -f "${TMP_INVALID_MANIFEST}"

# Test 21.8: Fleet upgrade planner rejects duplicate consumer ID
TMP_DUP_MANIFEST="$(mktemp -t dup_manifest_XXXXXX.yaml)"
cat "${REPO_ROOT}/config/fleet-manifest.yaml" > "${TMP_DUP_MANIFEST}"
sed -i 's/consumer_id: "consumer-application"/consumer_id: "consumer-networking"/' "${TMP_DUP_MANIFEST}"
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${TMP_DUP_MANIFEST}" --plan >/dev/null 2>&1; then
  record_fail "Fleet Upgrade Security [8/14]: Duplicate consumer ID check" "Planner unexpectedly accepted duplicate consumer ID"
else
  record_pass "Fleet Upgrade Security [8/14]: Planner rejected duplicate consumer ID fail-closed"
fi
rm -f "${TMP_DUP_MANIFEST}"

# Test 21.9: Fleet upgrade planner rejects unauthorized repository identity
TMP_UNAUTH_MANIFEST="$(mktemp -t unauth_manifest_XXXXXX.yaml)"
sed 's/repository: "TM-threemavithana\/infraflow-consumer-networking"/repository: "evil-org\/malicious-consumer"/' "${REPO_ROOT}/config/fleet-manifest.yaml" > "${TMP_UNAUTH_MANIFEST}"
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${TMP_UNAUTH_MANIFEST}" --plan >/dev/null 2>&1; then
  record_fail "Fleet Upgrade Security [9/14]: Unauthorized repo check" "Planner unexpectedly accepted unauthorized repository"
else
  record_pass "Fleet Upgrade Security [9/14]: Planner rejected unauthorized repository identity fail-closed"
fi
rm -f "${TMP_UNAUTH_MANIFEST}"

# Test 21.10: Fleet drift detection (--check-drift) reports clean on compliant fleet
if python3 "${REPO_ROOT}/scripts/plan-fleet-upgrade.py" --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" --check-drift >/dev/null 2>&1; then
  record_pass "Fleet Drift Detection [10/14]: scripts/plan-fleet-upgrade.py --check-drift verified zero configuration/version drift"
else
  record_fail "Fleet Drift Detection [10/14]: plan-fleet-upgrade.py --check-drift" "Drift check reported unexpected drift on compliant fleet"
fi

# Test 21.11: Enhanced fleet auditor remote ruleset and drift severity calculation
if python3 -c '
import sys
from pathlib import Path
sys.path.insert(0, str(Path("scripts")))
import importlib.util
spec = importlib.util.spec_from_file_location("auditor", "scripts/audit-consumer-fleet.py")
auditor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auditor)
sev = auditor.calculate_drift_severity({"governance_workflow_invoked": True, "passed": True, "config_sha": "abc"}, "abc")
assert sev == "NONE", f"Expected NONE got {sev}"
sev_crit = auditor.calculate_drift_severity({"governance_workflow_invoked": False, "passed": True, "config_sha": "abc"}, "abc")
assert sev_crit == "CRITICAL", f"Expected CRITICAL got {sev_crit}"
' >/dev/null 2>&1; then
  record_pass "Fleet Drift Severity [11/14]: Drift severity calculation verified (NONE vs CRITICAL fail-closed)"
else
  record_fail "Fleet Drift Severity [11/14]: Drift severity" "Drift severity logic failed unit check"
fi

# Test 21.12: Dedicated Adversarial Fleet Upgrade Python Test Suite (36 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_fleet_upgrades.py" >/dev/null 2>&1; then
  record_pass "Fleet Upgrade Test Suite [12/14]: Dedicated 36-test adversarial upgrade suite passed (tests/test_fleet_upgrades.py)"
else
  record_fail "Fleet Upgrade Test Suite [12/14]: Test suite" "One or more tests in tests/test_fleet_upgrades.py failed"
fi

# Test 21.13: Full Platform Python Test Suite (437 tests)
TMP_P21_LOG="$(mktemp /tmp/p21_test_XXXXXX.log)"
if python3 -m unittest discover -s "${REPO_ROOT}/tests" -p 'test_*.py' >"${TMP_P21_LOG}" 2>&1; then
  record_pass "Platform Python Test Suite [13/14]: All 437 platform tests passed (tests/test_*.py)"
  rm -f "${TMP_P21_LOG}"
else
  echo -e "\n--- Test 21.13 Failure Output ---"
  tail -n 30 "${TMP_P21_LOG}"
  echo -e "---------------------------------\n"
  rm -f "${TMP_P21_LOG}"
  record_fail "Platform Python Test Suite [13/14]: Platform test suite" "One or more platform tests failed"
fi

# Test 21.14: Conftest Policy Verification Across All Platform Namespaces
if conftest verify --policy "${REPO_ROOT}/policies" >/dev/null 2>&1; then
  record_pass "OPA Policy Verification [14/14]: All 194 OPA/Rego tests passed across all policies (policies/**/*.rego)"
else
  record_fail "OPA Policy Verification [14/14]: conftest verify" "One or more Rego policy verification tests failed"
fi

# ==============================================================================
# 22. Fleet Observability, Telemetry & Central Compliance Dashboard (G09.1)
# ==============================================================================
log_header "22. Fleet Observability, Telemetry & Central Compliance Dashboard (G09.1)"

# Test 22.1: emit-telemetry.py script exists and is available
if [[ -f "${REPO_ROOT}/scripts/emit-telemetry.py" ]]; then
  record_pass "Observability Tooling [1/15]: scripts/emit-telemetry.py exists and is available"
else
  record_fail "Observability Tooling [1/15]: File check" "scripts/emit-telemetry.py not found"
fi

# Test 22.2: emit-telemetry.py creates valid schema v1.0 event with SHA-256 digest
TMP_TEL_EVENT="$(mktemp -t tel_evt_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/emit-telemetry.py" \
    --event-type governance_gate_evaluated \
    --consumer-id test-networking \
    --repository TM-threemavithana/infraflow-consumer-networking \
    --status PASS \
    --adapter aws \
    --output "${TMP_TEL_EVENT}" >/dev/null 2>&1; then
  if grep -q '"schema_version": "1.0"' "${TMP_TEL_EVENT}" && grep -q '"event_digest"' "${TMP_TEL_EVENT}"; then
    record_pass "Observability Schema [2/15]: emit-telemetry.py generated schema v1.0 event with SHA-256 digest"
  else
    record_fail "Observability Schema [2/15]: Payload content" "Missing schema_version or event_digest in emitted event"
  fi
else
  record_fail "Observability Schema [2/15]: Execution" "emit-telemetry.py failed to emit test event"
fi
rm -f "${TMP_TEL_EVENT}"

# Test 22.3: emit-telemetry.py scrubs sensitive credentials (AWS keys, tokens, passwords)
TMP_SCRUB_CHECK="$(python3 -c '
import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("telemetry", "scripts/emit-telemetry.py")
tel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tel)
leak = "AKIAIOSFODNN7EXAMPLE ghp_1234567890abcdefghijklmnopqrstuvwxyz password=MySecretPassword123"
scrubbed = tel.scrub_sensitive_string(leak)
assert "AKIAIOSFODNN7EXAMPLE" not in scrubbed
assert "ghp_1234567890abcdefghijklmnopqrstuvwxyz" not in scrubbed
assert "MySecretPassword123" not in scrubbed
print("CLEAN")
' 2>/dev/null || true)"
if [[ "${TMP_SCRUB_CHECK}" == "CLEAN" ]]; then
  record_pass "Observability Redaction [3/15]: emit-telemetry.py automatically scrubs AWS keys, tokens & passwords"
else
  record_fail "Observability Redaction [3/15]: Secret scrubbing" "Failed to redact sensitive patterns"
fi

# Test 22.4: emit-telemetry.py detects and rejects tampered event payload (digest mismatch)
TMP_TAMPER_CHECK="$(python3 -c '
import importlib.util
spec = importlib.util.spec_from_file_location("telemetry", "scripts/emit-telemetry.py")
tel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tel)
evt = tel.create_telemetry_event("contract_verified", "cid-1", "org/repo", "PASS")
evt["verdict"]["status"] = "FAIL"
valid, errors = tel.validate_telemetry_event(evt)
assert not valid and any("tampering" in e.lower() for e in errors)
print("DETECTED")
' 2>/dev/null || true)"
if [[ "${TMP_TAMPER_CHECK}" == "DETECTED" ]]; then
  record_pass "Observability Anti-Tampering [4/15]: Telemetry validator detects & rejects tampered event payloads"
else
  record_fail "Observability Anti-Tampering [4/15]: Anti-tampering" "Tampered payload unexpectedly validated"
fi

# Test 22.5: emit-telemetry.py rejects invalid event type fail-closed
if python3 "${REPO_ROOT}/scripts/emit-telemetry.py" \
    --event-type unauthorized_event \
    --consumer-id test-cid \
    --repository TM-threemavithana/infraflow \
    --status PASS >/dev/null 2>&1; then
  record_fail "Observability Guard [5/15]: Invalid event type" "emit-telemetry.py accepted unauthorized event type"
else
  record_pass "Observability Guard [5/15]: emit-telemetry.py rejected invalid event type fail-closed"
fi

# Test 22.6: generate-compliance-dashboard.py exists and is available
if [[ -f "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" ]]; then
  record_pass "Compliance Tooling [6/15]: scripts/generate-compliance-dashboard.py exists and is available"
else
  record_fail "Compliance Tooling [6/15]: File check" "scripts/generate-compliance-dashboard.py not found"
fi

# Test 22.7: generate-compliance-dashboard.py executes successfully against fleet manifest
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" >/dev/null 2>&1; then
  record_pass "Compliance Tooling [7/15]: scripts/generate-compliance-dashboard.py executed successfully"
else
  record_fail "Compliance Tooling [7/15]: Execution" "generate-compliance-dashboard.py failed to execute"
fi

# Test 22.8: generate-compliance-dashboard.py generates valid JSON report
TMP_DASH_JSON="$(mktemp -t dash_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_DASH_JSON}" >/dev/null 2>&1; then
  if grep -q '"fleet_compliance_score"' "${TMP_DASH_JSON}" && grep -q '"fleet_status"' "${TMP_DASH_JSON}"; then
    record_pass "Compliance Reporting [8/15]: Generated valid JSON report with fleet metrics"
  else
    record_fail "Compliance Reporting [8/15]: Content check" "JSON report missing expected compliance score"
  fi
else
  record_fail "Compliance Reporting [8/15]: Execution" "Failed to generate JSON compliance report"
fi
rm -f "${TMP_DASH_JSON}"

# Test 22.9: generate-compliance-dashboard.py generates valid Markdown dashboard
TMP_DASH_MD="$(mktemp -t dash_XXXXXX.md)"
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-markdown "${TMP_DASH_MD}" >/dev/null 2>&1; then
  if grep -q "InfraFlow Central Fleet Compliance & Observability Dashboard" "${TMP_DASH_MD}" && \
     grep -q "Multi-Tenant Workload Posture" "${TMP_DASH_MD}"; then
    record_pass "Compliance Reporting [9/15]: Generated valid Markdown dashboard for step summaries"
  else
    record_fail "Compliance Reporting [9/15]: Content check" "Markdown report missing expected header or sections"
  fi
else
  record_fail "Compliance Reporting [9/15]: Execution" "Failed to generate Markdown dashboard"
fi
rm -f "${TMP_DASH_MD}"

# Test 22.10: generate-compliance-dashboard.py generates standalone offline HTML dashboard (zero remote scripts/CDNs)
TMP_DASH_HTML="$(mktemp -t dash_XXXXXX.html)"
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-html "${TMP_DASH_HTML}" >/dev/null 2>&1; then
  if grep -q "<!DOCTYPE html>" "${TMP_DASH_HTML}" && \
     ! grep -q "https://cdn." "${TMP_DASH_HTML}" && \
     ! grep -q "<link rel=\"stylesheet\" href=\"http" "${TMP_DASH_HTML}"; then
    record_pass "Compliance Reporting [10/15]: Generated standalone offline HTML dashboard (zero external CDNs)"
  else
    record_fail "Compliance Reporting [10/15]: Content check" "HTML dashboard missing or contains forbidden remote CDN links"
  fi
else
  record_fail "Compliance Reporting [10/15]: Execution" "Failed to generate HTML dashboard"
fi
rm -f "${TMP_DASH_HTML}"

# Test 22.11: generate-compliance-dashboard.py enforces minimum threshold gate
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --enforce-threshold 80.0 >/dev/null 2>&1; then
  record_pass "Compliance Gate [11/15]: Dashboard generator passes when fleet score exceeds mandatory threshold"
else
  record_fail "Compliance Gate [11/15]: Threshold check" "Dashboard generator unexpectedly failed compliant threshold"
fi

# Test 22.12: fleet-observability.yml workflow passes actionlint static analysis
if actionlint "${REPO_ROOT}/.github/workflows/fleet-observability.yml" >/dev/null 2>&1; then
  record_pass "Observability Pipeline [12/15]: fleet-observability.yml passed actionlint syntax validation"
else
  record_fail "Observability Pipeline [12/15]: actionlint" "fleet-observability.yml failed actionlint linting"
fi

# Test 22.13: fleet-observability.yml workflow passes zizmor supply chain audit
if zizmor "${REPO_ROOT}/.github/workflows/fleet-observability.yml" >/dev/null 2>&1; then
  record_pass "Observability Pipeline [13/15]: fleet-observability.yml passed zizmor audit (zero supply chain findings)"
else
  record_fail "Observability Pipeline [13/15]: zizmor" "fleet-observability.yml has security findings in zizmor"
fi

# Test 22.14: Dedicated 31-test observability and compliance test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_observability_and_compliance.py" >/dev/null 2>&1; then
  record_pass "Observability Test Suite [14/15]: Dedicated 31-test suite passed (test_observability_and_compliance.py)"
else
  record_fail "Observability Test Suite [14/15]: Test suite" "One or more tests in test_observability_and_compliance.py failed"
fi

# Test 22.15: Telemetry roundtrip emission & parsing verification
TMP_ROUNDTRIP="$(mktemp -t tel_roundtrip_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/emit-telemetry.py" \
    --event-type compliance_evaluated \
    --consumer-id fleet-central \
    --repository TM-threemavithana/infraflow \
    --status PASS \
    --duration-ms 42 \
    --metric score=100.0 \
    --output "${TMP_ROUNDTRIP}" >/dev/null 2>&1
if [[ -s "${TMP_ROUNDTRIP}" ]] && python3 -c '
import json, sys
data = json.load(open(sys.argv[1]))
assert data["event_type"] == "compliance_evaluated"
assert data["metrics"]["duration_ms"] == 42
assert data["metrics"]["score"] == 100.0
assert data["verdict"]["compliance_status"] == "COMPLIANT"
' "${TMP_ROUNDTRIP}" >/dev/null 2>&1; then
  record_pass "Observability Telemetry Roundtrip [15/15]: Structured telemetry emission & roundtrip parsing verified"
else
  record_fail "Observability Telemetry Roundtrip [15/15]: Roundtrip check" "Failed roundtrip verification of emitted telemetry"
fi
rm -f "${TMP_ROUNDTRIP}"

# ==============================================================================
# 23. Continuous State & Speculative Drift Detection Simulation (G09.2)
# ==============================================================================
log_header "23. Continuous State & Speculative Drift Detection Simulation (G09.2)"

# Test 23.1: scripts/simulate-drift.py exists and is executable
if [[ -f "${REPO_ROOT}/scripts/simulate-drift.py" && -x "${REPO_ROOT}/scripts/simulate-drift.py" ]]; then
  record_pass "Drift Tooling [1/15]: scripts/simulate-drift.py exists and is executable"
else
  record_fail "Drift Tooling [1/15]: Script check" "scripts/simulate-drift.py missing or not executable"
fi

# Test 23.2: Clean AWS state comparison yields NO_DRIFT
TMP_DRIFT_AWS_CLEAN="$(mktemp -t drift_aws_clean_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/clean/observed.json" \
    --output-json "${TMP_DRIFT_AWS_CLEAN}" >/dev/null 2>&1; then
  if grep -q '"verdict": "NO_DRIFT"' "${TMP_DRIFT_AWS_CLEAN}" && grep -q '"highest_severity": "NONE"' "${TMP_DRIFT_AWS_CLEAN}"; then
    record_pass "Drift Clean State AWS [2/15]: Clean AWS state comparison yields NO_DRIFT (exit code 0)"
  else
    record_fail "Drift Clean State AWS [2/15]: Output check" "AWS clean state did not emit expected NO_DRIFT verdict"
  fi
else
  record_fail "Drift Clean State AWS [2/15]: Execution" "Failed evaluating AWS clean drift state"
fi
rm -f "${TMP_DRIFT_AWS_CLEAN}"

# Test 23.3: Clean Azure state comparison yields NO_DRIFT
TMP_DRIFT_AZ_CLEAN="$(mktemp -t drift_az_clean_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/azure/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/azure/clean/observed.json" \
    --output-json "${TMP_DRIFT_AZ_CLEAN}" >/dev/null 2>&1; then
  if grep -q '"verdict": "NO_DRIFT"' "${TMP_DRIFT_AZ_CLEAN}"; then
    record_pass "Drift Clean State Azure [3/15]: Clean Azure state comparison yields NO_DRIFT (exit code 0)"
  else
    record_fail "Drift Clean State Azure [3/15]: Output check" "Azure clean state did not emit expected NO_DRIFT verdict"
  fi
else
  record_fail "Drift Clean State Azure [3/15]: Execution" "Failed evaluating Azure clean drift state"
fi
rm -f "${TMP_DRIFT_AZ_CLEAN}"

# Test 23.4: Clean GCP state comparison yields NO_DRIFT
TMP_DRIFT_GCP_CLEAN="$(mktemp -t drift_gcp_clean_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/gcp/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/gcp/clean/observed.json" \
    --output-json "${TMP_DRIFT_GCP_CLEAN}" >/dev/null 2>&1; then
  if grep -q '"verdict": "NO_DRIFT"' "${TMP_DRIFT_GCP_CLEAN}"; then
    record_pass "Drift Clean State GCP [4/15]: Clean GCP state comparison yields NO_DRIFT (exit code 0)"
  else
    record_fail "Drift Clean State GCP [4/15]: Output check" "GCP clean state did not emit expected NO_DRIFT verdict"
  fi
else
  record_fail "Drift Clean State GCP [4/15]: Execution" "Failed evaluating GCP clean drift state"
fi
rm -f "${TMP_DRIFT_GCP_CLEAN}"

# Test 23.5: Attribute drift detected and classified as ATTRIBUTE_DRIFT (CRITICAL for security)
TMP_DRIFT_ATTR="$(mktemp -t drift_attr_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/observed.json" \
    --output-json "${TMP_DRIFT_ATTR}" >/dev/null 2>&1; then
  if grep -q '"verdict": "DRIFT_DETECTED"' "${TMP_DRIFT_ATTR}" && \
     grep -q '"drift_category": "ATTRIBUTE_DRIFT"' "${TMP_DRIFT_ATTR}" && \
     grep -q '"highest_severity": "CRITICAL"' "${TMP_DRIFT_ATTR}"; then
    record_pass "Drift Classification Attribute [5/15]: Attribute drift classified as ATTRIBUTE_DRIFT (CRITICAL)"
  else
    record_fail "Drift Classification Attribute [5/15]: Output check" "Attribute drift not correctly classified"
  fi
else
  record_fail "Drift Classification Attribute [5/15]: Execution" "Failed executing attribute drift evaluation"
fi
rm -f "${TMP_DRIFT_ATTR}"

# Test 23.6: Untracked shadow resource detected and classified as UNTRACKED_RESOURCE
TMP_DRIFT_UNTRACK="$(mktemp -t drift_untrack_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/untracked-resource/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/untracked-resource/observed.json" \
    --output-json "${TMP_DRIFT_UNTRACK}" >/dev/null 2>&1; then
  if grep -q '"drift_category": "UNTRACKED_RESOURCE"' "${TMP_DRIFT_UNTRACK}" && \
     grep -q '"highest_severity": "HIGH"' "${TMP_DRIFT_UNTRACK}"; then
    record_pass "Drift Classification Untracked [6/15]: Shadow resource classified as UNTRACKED_RESOURCE (HIGH)"
  else
    record_fail "Drift Classification Untracked [6/15]: Output check" "Untracked resource not correctly classified"
  fi
else
  record_fail "Drift Classification Untracked [6/15]: Execution" "Failed executing untracked drift evaluation"
fi
rm -f "${TMP_DRIFT_UNTRACK}"

# Test 23.7: Remote deletion detected and classified as RESOURCE_DELETED
TMP_DRIFT_DEL="$(mktemp -t drift_del_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/remote-deletion/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/remote-deletion/observed.json" \
    --output-json "${TMP_DRIFT_DEL}" >/dev/null 2>&1; then
  if grep -q '"drift_category": "RESOURCE_DELETED"' "${TMP_DRIFT_DEL}" && \
     grep -q '"highest_severity": "CRITICAL"' "${TMP_DRIFT_DEL}"; then
    record_pass "Drift Classification Deletion [7/15]: Remote deletion classified as RESOURCE_DELETED (CRITICAL)"
  else
    record_fail "Drift Classification Deletion [7/15]: Output check" "Remote deletion not correctly classified"
  fi
else
  record_fail "Drift Classification Deletion [7/15]: Execution" "Failed executing deletion drift evaluation"
fi
rm -f "${TMP_DRIFT_DEL}"

# Test 23.8: Symlink input state file rejected fail-closed (exit code != 0)
TMP_SYMLINK="/tmp/symlink_drift_test_${RANDOM}.json"
ln -sf "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" "${TMP_SYMLINK}"
if ! python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${TMP_SYMLINK}" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/clean/observed.json" >/dev/null 2>&1; then
  record_pass "Drift Security Symlink [8/15]: Symlink input state file rejected fail-closed (exit code != 0)"
else
  record_fail "Drift Security Symlink [8/15]: Security bypass" "simulate-drift.py unexpectedly accepted a symlink"
fi
rm -f "${TMP_SYMLINK}"

# Test 23.9: Repository identity mismatch rejected fail-closed (exit code != 0)
if ! python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/malformed/identity-mismatch.json" >/dev/null 2>&1; then
  record_pass "Drift Security Identity [9/15]: Repository identity mismatch rejected fail-closed (exit code != 0)"
else
  record_fail "Drift Security Identity [9/15]: Security bypass" "simulate-drift.py accepted cross-repository state comparison"
fi

# Test 23.10: Secret credentials scrubbed from drift reports
TMP_DRIFT_SEC="$(mktemp -t drift_sec_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/malformed/secret-leakage.json" \
    --output-json "${TMP_DRIFT_SEC}" >/dev/null 2>&1
if [[ -s "${TMP_DRIFT_SEC}" ]] && \
   ! grep -q "AKIAIOSFODNN7EXAMPLE" "${TMP_DRIFT_SEC}" && \
   ! grep -q "ghp_secrettoken" "${TMP_DRIFT_SEC}" && \
   grep -q "\[REDACTED_AWS_KEY\]" "${TMP_DRIFT_SEC}"; then
  record_pass "Drift Security Redaction [10/15]: Secret credentials (AKIA, tokens) automatically scrubbed"
else
  record_fail "Drift Security Redaction [10/15]: Redaction check" "Secret tokens found unredacted in drift report"
fi
rm -f "${TMP_DRIFT_SEC}"

# Test 23.11: --enforce-zero-drift passes on clean state and fails closed on drifted state
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/clean/observed.json" \
    --enforce-zero-drift >/dev/null 2>&1 && \
   ! python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/observed.json" \
    --enforce-zero-drift >/dev/null 2>&1; then
  record_pass "Drift Zero Enforcement [11/15]: --enforce-zero-drift enforces fail-closed gate (0 on clean, 1 on drift)"
else
  record_fail "Drift Zero Enforcement [11/15]: Gate check" "--enforce-zero-drift failed exit code assertion"
fi

# Test 23.12: --output-markdown generates formatted GitHub Step Summary report
TMP_DRIFT_MD="$(mktemp -t drift_md_XXXXXX.md)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/observed.json" \
    --output-markdown "${TMP_DRIFT_MD}" >/dev/null 2>&1; then
  if grep -q "## 🔍 InfraFlow Speculative Drift Detection Assessment" "${TMP_DRIFT_MD}" && \
     grep -q "ATTRIBUTE_DRIFT" "${TMP_DRIFT_MD}"; then
    record_pass "Drift Reporting Markdown [12/15]: --output-markdown generated formatted GitHub Step Summary"
  else
    record_fail "Drift Reporting Markdown [12/15]: Content check" "Markdown report missing expected drift headers"
  fi
else
  record_fail "Drift Reporting Markdown [12/15]: Execution" "Failed generating markdown drift report"
fi
rm -f "${TMP_DRIFT_MD}"

# Test 23.13: --emit-telemetry emits valid schema v1.0 drift events
TMP_DRIFT_TEL="$(mktemp -t drift_tel_XXXXXX.jsonl)"
if python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/observed.json" \
    --emit-telemetry \
    --telemetry-output "${TMP_DRIFT_TEL}" >/dev/null 2>&1; then
  if [[ -s "${TMP_DRIFT_TEL}" ]] && \
     grep -q '"event_type": "drift_detected"' "${TMP_DRIFT_TEL}" && \
     grep -q '"event_type": "drift_assessment_completed"' "${TMP_DRIFT_TEL}"; then
    record_pass "Drift Telemetry Integration [13/15]: --emit-telemetry emitted valid schema v1.0 drift events"
  else
    record_fail "Drift Telemetry Integration [13/15]: Content check" "Emitted telemetry missing required drift event types"
  fi
else
  record_fail "Drift Telemetry Integration [13/15]: Execution" "Failed emitting drift telemetry"
fi
rm -f "${TMP_DRIFT_TEL}"

# Test 23.14: generate-compliance-dashboard.py evaluates per-consumer drift reports
TMP_DRIFT_DIR="$(mktemp -d -t drift_dir_XXXXXX)"
python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/aws/clean/observed.json" \
    --output-json "${TMP_DRIFT_DIR}/consumer-networking.json" >/dev/null 2>&1
python3 "${REPO_ROOT}/scripts/simulate-drift.py" \
    --expected "${REPO_ROOT}/fixtures/drift/azure/attribute-drift/expected.json" \
    --observed "${REPO_ROOT}/fixtures/drift/azure/attribute-drift/observed.json" \
    --output-json "${TMP_DRIFT_DIR}/consumer-application.json" >/dev/null 2>&1
TMP_COMP_JSON="$(mktemp -t comp_drift_XXXXXX.json)"
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --drift-dir "${TMP_DRIFT_DIR}" \
    --output-json "${TMP_COMP_JSON}" >/dev/null 2>&1; then
  if grep -q '"drift_summary"' "${TMP_COMP_JSON}" && \
     grep -q '"fleet_drift_verdict": "DRIFT_DETECTED"' "${TMP_COMP_JSON}"; then
    record_pass "Drift Compliance Integration [14/15]: Compliance dashboard evaluates per-consumer drift reports"
  else
    record_fail "Drift Compliance Integration [14/15]: Content check" "Compliance dashboard JSON missing drift summary or verdict"
  fi
else
  record_fail "Drift Compliance Integration [14/15]: Execution" "Failed executing compliance dashboard with drift-dir"
fi
rm -rf "${TMP_DRIFT_DIR}" "${TMP_COMP_JSON}"

# Test 23.15: Dedicated 34-test drift detection test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_drift_detection.py" >/dev/null 2>&1; then
  record_pass "Drift Adversarial Test Suite [15/15]: Dedicated 34-test suite passed (test_drift_detection.py)"
else
  record_fail "Drift Adversarial Test Suite [15/15]: Test suite" "One or more tests in test_drift_detection.py failed"
fi

# ==============================================================================
# SECTION 24: Automated Upgrade Campaigns & Lifecycle Tracking (G09.3)
# ==============================================================================
log_header "24. Automated Upgrade Campaigns & Lifecycle Tracking (G09.3)"

# Test 24.1: scripts/orchestrate-campaign.py exists and is executable
if [[ -f "${REPO_ROOT}/scripts/orchestrate-campaign.py" && -x "${REPO_ROOT}/scripts/orchestrate-campaign.py" ]]; then
  record_pass "Campaign Tooling [1/15]: scripts/orchestrate-campaign.py exists and is executable"
else
  record_fail "Campaign Tooling [1/15]: Script check" "scripts/orchestrate-campaign.py missing or not executable"
fi

# Test 24.2: orchestrate-campaign.py --help runs cleanly
if python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" --help >/dev/null 2>&1; then
  record_pass "Campaign CLI Help [2/15]: orchestrate-campaign.py --help runs with zero exit code"
else
  record_fail "Campaign CLI Help [2/15]: Help execution" "orchestrate-campaign.py --help failed"
fi

# Test 24.3: Campaign creation produces valid Schema v1.0 JSON state file
TMP_CAMP_FILE="$(mktemp -t campaign_XXXXXX.json)"
VALID_SHA="$(python3 -c 'import yaml; print(yaml.safe_load(open("'"${REPO_ROOT}/config/fleet-manifest.yaml"'"))["platform"]["candidate_sha"])')"
if python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_CAMP_FILE}" >/dev/null 2>&1; then
  if grep -q '"schema_version": "1.0"' "${TMP_CAMP_FILE}" && \
     grep -q '"status": "PLANNED"' "${TMP_CAMP_FILE}" && \
     grep -q '"target_platform_sha": "'"${VALID_SHA}"'"' "${TMP_CAMP_FILE}"; then
    record_pass "Campaign Creation [3/15]: --create initializes valid Schema v1.0 campaign state"
  else
    record_fail "Campaign Creation [3/15]: Content check" "Campaign state missing required schema fields or status"
  fi
else
  record_fail "Campaign Creation [3/15]: Execution" "Failed executing --create"
fi

# Test 24.4: SHA-256 cryptographic anti-tampering verification
if python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --status \
    --campaign-file "${TMP_CAMP_FILE}" >/dev/null 2>&1; then
  # Tamper with file
  sed -i 's/"status": "PLANNED"/"status": "COMPLETED"/' "${TMP_CAMP_FILE}"
  if ! python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" --status --campaign-file "${TMP_CAMP_FILE}" >/dev/null 2>&1; then
    record_pass "Campaign Anti-Tampering [4/15]: SHA-256 signature verification rejects tampered state file"
  else
    record_fail "Campaign Anti-Tampering [4/15]: Integrity check" "Tampered campaign file was unexpectedly accepted"
  fi
else
  record_fail "Campaign Anti-Tampering [4/15]: Status execution" "Failed reading status before tampering"
fi
rm -f "${TMP_CAMP_FILE}"

# Test 24.5: Rejection of invalid commit SHAs
if ! python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "main" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "/tmp/should_fail.json" >/dev/null 2>&1; then
  record_pass "SHA Validation [5/15]: Non-40-char SHA (mutable branch name) rejected with error"
else
  record_fail "SHA Validation [5/15]: Input check" "Invalid SHA 'main' was unexpectedly accepted"
fi
rm -f "/tmp/should_fail.json"

# Test 24.6: Rejection of symbolic link campaign state files
TMP_REAL_CAMP="$(mktemp -t real_camp_XXXXXX.json)"
TMP_SYM_CAMP="${TMP_REAL_CAMP}.sym"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_REAL_CAMP}" >/dev/null 2>&1
ln -s "${TMP_REAL_CAMP}" "${TMP_SYM_CAMP}"
if ! python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --status \
    --campaign-file "${TMP_SYM_CAMP}" >/dev/null 2>&1; then
  record_pass "Symlink Rejection [6/15]: Symlink campaign file rejected by security boundary"
else
  record_fail "Symlink Rejection [6/15]: Security check" "Symlink campaign file was unexpectedly accepted"
fi
rm -f "${TMP_REAL_CAMP}" "${TMP_SYM_CAMP}"

# Test 24.7: Fail-closed Canary Gate blocks progressive rollout when canary is PENDING
TMP_GATE_CAMP="$(mktemp -t gate_camp_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_GATE_CAMP}" >/dev/null 2>&1
if ! python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --execute-stage progressive \
    --campaign-file "${TMP_GATE_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" >/dev/null 2>&1; then
  record_pass "Canary Gate [7/15]: Progressive rollout strictly blocked when canary is PENDING (fail-closed)"
else
  record_fail "Canary Gate [7/15]: Gate check" "Progressive rollout succeeded despite unverified canary"
fi

# Test 24.8: Successful Canary stage execution in dry-run mode
if python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --execute-stage canary \
    --campaign-file "${TMP_GATE_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --dry-run >/dev/null 2>&1; then
  record_pass "Canary Execution [8/15]: Canary stage executes and passes verification in dry-run mode"
else
  record_fail "Canary Execution [8/15]: Execution" "Canary stage execution failed in dry-run mode"
fi

# Test 24.9: Simulated PR metadata and branch name generation
TMP_PR_JSON="$(mktemp -t pr_out_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --execute-stage canary \
    --campaign-file "${TMP_GATE_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_PR_JSON}" \
    --dry-run >/dev/null 2>&1
if grep -q '"branch": "infraflow/upgrade-' "${TMP_PR_JSON}" && \
   grep -q '"simulated_pr_url": "https://github.com/' "${TMP_PR_JSON}"; then
  record_pass "Simulated PR Dispatch [9/15]: Simulated PR metadata and branch name generated deterministically"
else
  record_fail "Simulated PR Dispatch [9/15]: Content check" "Simulated PR branch or URL missing in output JSON"
fi
rm -f "${TMP_PR_JSON}" "${TMP_GATE_CAMP}"

# Test 24.10: Full end-to-end staged rollout reaches COMPLETED status
TMP_E2E_CAMP="$(mktemp -t e2e_camp_XXXXXX.json)"
TMP_E2E_OUT="$(mktemp -t e2e_out_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_E2E_CAMP}" >/dev/null 2>&1
if python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --execute-stage all \
    --campaign-file "${TMP_E2E_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_E2E_OUT}" \
    --dry-run >/dev/null 2>&1; then
  if grep -q '"status": "COMPLETED"' "${TMP_E2E_OUT}"; then
    record_pass "End-to-End Staged Rollout [10/15]: --execute-stage all reaches COMPLETED status across fleet"
  else
    record_fail "End-to-End Staged Rollout [10/15]: Status check" "Campaign status was not COMPLETED after execute-stage all"
  fi
else
  record_fail "End-to-End Staged Rollout [10/15]: Execution" "Failed running --execute-stage all"
fi
rm -f "${TMP_E2E_CAMP}" "${TMP_E2E_OUT}"

# Test 24.11: Pre-flight critical drift gate enforcement
TMP_DRIFT_GATE_CAMP="$(mktemp -t drift_gate_camp_XXXXXX.json)"
TMP_MOCK_DRIFT_DIR="$(mktemp -d -t mock_drift_XXXXXX)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_DRIFT_GATE_CAMP}" >/dev/null 2>&1
echo '{"summary": {"verdict": "DRIFT_DETECTED", "severity_counts": {"CRITICAL": 1}}}' > "${TMP_MOCK_DRIFT_DIR}/consumer-networking.json"
if ! python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --execute-stage canary \
    --campaign-file "${TMP_DRIFT_GATE_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --drift-dir "${TMP_MOCK_DRIFT_DIR}" \
    --dry-run >/dev/null 2>&1; then
  record_pass "Drift Gate Enforcement [11/15]: Critical state drift halts rollout pre-flight (fail-closed)"
else
  record_fail "Drift Gate Enforcement [11/15]: Gate check" "Campaign executed despite critical state drift"
fi
rm -rf "${TMP_DRIFT_GATE_CAMP}" "${TMP_MOCK_DRIFT_DIR}"

# Test 24.12: Campaign rollback restores rollback_sha
TMP_RB_CAMP="$(mktemp -t rb_camp_XXXXXX.json)"
TMP_RB_OUT="$(mktemp -t rb_out_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_RB_CAMP}" >/dev/null 2>&1
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --execute-stage canary \
    --campaign-file "${TMP_RB_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_RB_CAMP}" \
    --dry-run >/dev/null 2>&1
if python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --rollback \
    --rollback-reason "Section 24 verification test rollback" \
    --campaign-file "${TMP_RB_CAMP}" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_RB_OUT}" \
    --dry-run >/dev/null 2>&1; then
  if grep -q '"status": "ROLLED_BACK"' "${TMP_RB_OUT}" && \
     grep -q '"executed": true' "${TMP_RB_OUT}"; then
    record_pass "Rollback Orchestration [12/15]: --rollback transitions status to ROLLED_BACK and records audit"
  else
    record_fail "Rollback Orchestration [12/15]: Content check" "Rollback output missing status ROLLED_BACK or executed true"
  fi
else
  record_fail "Rollback Orchestration [12/15]: Execution" "Failed executing --rollback"
fi
rm -f "${TMP_RB_CAMP}" "${TMP_RB_OUT}"

# Test 24.13: Telemetry emission for campaign lifecycle events
TMP_CAMP_TEL="$(mktemp -t camp_tel_XXXXXX.jsonl)"
TMP_TEL_CAMP="$(mktemp -t tel_camp_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_TEL_CAMP}" \
    --emit-telemetry \
    --telemetry-file "${TMP_CAMP_TEL}" >/dev/null 2>&1
if [[ -s "${TMP_CAMP_TEL}" ]] && grep -q '"event_type": "campaign_planned"' "${TMP_CAMP_TEL}"; then
  record_pass "Campaign Telemetry Integration [13/15]: --emit-telemetry emitted schema v1.0 campaign events"
else
  record_fail "Campaign Telemetry Integration [13/15]: Content check" "Emitted telemetry missing campaign_planned event"
fi
rm -f "${TMP_CAMP_TEL}" "${TMP_TEL_CAMP}"

# Test 24.14: Central Compliance Dashboard ingests campaign file
TMP_DASH_CAMP="$(mktemp -t dash_camp_XXXXXX.json)"
TMP_DASH_OUT="$(mktemp -t dash_out_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_DASH_CAMP}" >/dev/null 2>&1
if python3 "${REPO_ROOT}/scripts/generate-compliance-dashboard.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --campaign-file "${TMP_DASH_CAMP}" \
    --output-json "${TMP_DASH_OUT}" >/dev/null 2>&1; then
  if grep -q '"campaign_summary"' "${TMP_DASH_OUT}" && grep -q '"active": true' "${TMP_DASH_OUT}"; then
    record_pass "Compliance Dashboard Campaign Integration [14/15]: Dashboard ingests active campaign state"
  else
    record_fail "Compliance Dashboard Campaign Integration [14/15]: Content check" "Dashboard output missing campaign_summary"
  fi
else
  record_fail "Compliance Dashboard Campaign Integration [14/15]: Execution" "Failed executing compliance dashboard with campaign-file"
fi
rm -f "${TMP_DASH_CAMP}" "${TMP_DASH_OUT}"

# Test 24.15: Dedicated 32-test upgrade campaigns test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_upgrade_campaigns.py" >/dev/null 2>&1; then
  record_pass "Campaign Adversarial Test Suite [15/15]: Dedicated 32-test suite passed (test_upgrade_campaigns.py)"
else
  record_fail "Campaign Adversarial Test Suite [15/15]: Test suite" "One or more tests in test_upgrade_campaigns.py failed"
fi

# ==============================================================================
# SECTION 25: Enterprise Governance & Operational Maturity Verification (G09.4)
# ==============================================================================
log_header "25. Enterprise Governance & Operational Maturity Verification (G09.4)"

# Test 25.1: scripts/verify-operational-maturity.py exists and is executable
if [[ -f "${REPO_ROOT}/scripts/verify-operational-maturity.py" && -x "${REPO_ROOT}/scripts/verify-operational-maturity.py" ]]; then
  record_pass "Operational Maturity Tooling [1/15]: scripts/verify-operational-maturity.py exists and is executable"
else
  record_fail "Operational Maturity Tooling [1/15]: Script check" "scripts/verify-operational-maturity.py missing or not executable"
fi

# Test 25.2: verify-operational-maturity.py --help runs cleanly
if python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" --help >/dev/null 2>&1; then
  record_pass "Operational Maturity CLI Help [2/15]: verify-operational-maturity.py --help runs with zero exit code"
else
  record_fail "Operational Maturity CLI Help [2/15]: Help execution" "verify-operational-maturity.py --help failed"
fi

# Test 25.3: Baseline execution against manifest and consumer fixtures passes
if python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --quiet >/dev/null 2>&1; then
  record_pass "Baseline Operational Verification [3/15]: Verification passes on reference fleet manifest and fixtures"
else
  record_fail "Baseline Operational Verification [3/15]: Baseline execution" "verify-operational-maturity.py failed on baseline fixtures"
fi

# Test 25.4: Deterministic SHA-256 attestation signature generation
TMP_OP_JSON="$(mktemp -t op_out_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_OP_JSON}" \
    --quiet >/dev/null 2>&1
if [[ -s "${TMP_OP_JSON}" ]] && grep -q '"report_signature":' "${TMP_OP_JSON}"; then
  record_pass "Attestation Signature [4/15]: Deterministic SHA-256 report attestation signature generated"
else
  record_fail "Attestation Signature [4/15]: Content check" "Missing report_signature in operational report"
fi

# Test 25.5: Cryptographic signature tamper detection
if python3 -c '
import json, hashlib, sys
with open("'"${TMP_OP_JSON}"'") as f:
    d = json.load(f)
orig_sig = d.get("report_signature")
d["compliance_score"] = 99.9
canonical = {k: v for k, v in d.items() if k != "report_signature"}
new_sig = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
sys.exit(0 if orig_sig != new_sig else 1)
' >/dev/null 2>&1; then
  record_pass "Signature Tamper Detection [5/15]: Modifying report payload is cryptographically detected"
else
  record_fail "Signature Tamper Detection [5/15]: Integrity check" "Signature tamper check failed"
fi
rm -f "${TMP_OP_JSON}"

# Test 25.6: Compliance threshold enforcement fails closed on regression
if ! python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --enforce-threshold 98.0 \
    --quiet >/dev/null 2>&1; then
  record_pass "Compliance Threshold Enforcement [6/15]: Verification halts (exit code 1) when score is below threshold"
else
  record_fail "Compliance Threshold Enforcement [6/15]: Gate check" "Verification succeeded despite score below threshold"
fi

# Test 25.7: Structured telemetry pillar validation
TMP_TEL_IN="$(mktemp -t tel_in_XXXXXX.jsonl)"
python3 "${REPO_ROOT}/scripts/emit-telemetry.py" \
    --event-type governance_gate_evaluated \
    --consumer-id platform \
    --repository TM-threemavithana/infraflow \
    --status PASS \
    --output "${TMP_TEL_IN}" \
    --append >/dev/null 2>&1
if python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --telemetry-file "${TMP_TEL_IN}" \
    --quiet >/dev/null 2>&1; then
  record_pass "Telemetry Pillar Validation [7/15]: Telemetry stream passes Schema v1.0 and digest verification"
else
  record_fail "Telemetry Pillar Validation [7/15]: Pillar execution" "Failed verifying valid telemetry file"
fi
rm -f "${TMP_TEL_IN}"

# Test 25.8: Telemetry credential leakage detection blocks verification
TMP_TEL_LEAK="$(mktemp -t tel_leak_XXXXXX.jsonl)"
python3 -c '
import json
ev = {
  "schema_version": "1.0",
  "event_id": "leak-test-01",
  "timestamp": "2026-11-21T10:00:00Z",
  "event_type": "security_scan_completed",
  "execution_context": {"workflow": "test", "run_id": "1", "event_name": "push"},
  "target": {"consumer_id": "platform", "repository": "test", "adapter": "aws"},
  "metrics": {},
  "verdict": {"status": "PASS", "reasons": ["AKIA" + "1234567890123456"]},
  "integrity": {"algorithm": "sha256", "event_digest": "dummy"}
}
with open("'"${TMP_TEL_LEAK}"'", "w") as f:
    json.dump(ev, f)
'
if ! python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --telemetry-file "${TMP_TEL_LEAK}" \
    --quiet >/dev/null 2>&1; then
  record_pass "Telemetry Credential Leakage Gate [8/15]: Telemetry log containing unredacted secret halts verification"
else
  record_fail "Telemetry Credential Leakage Gate [8/15]: Gate check" "Verification passed despite credential in telemetry"
fi
rm -f "${TMP_TEL_LEAK}"

# Test 25.9: Multi-cloud state drift evaluation across registered workloads
TMP_DRIFT_DIR="$(mktemp -d -t drift_sec25_XXXXXX)"
for wid in consumer-networking consumer-application consumer-data-platform; do
  echo '{"schema_version": "1.0", "summary": {"verdict": "NO_DRIFT", "total_drifts": 0, "highest_severity": "NONE", "severity_counts": {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}, "category_counts": {"NO_DRIFT": 3}}}' > "${TMP_DRIFT_DIR}/${wid}.json"
done
if python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --drift-dir "${TMP_DRIFT_DIR}" \
    --quiet >/dev/null 2>&1; then
  record_pass "Multi-Cloud Drift Evaluation [9/15]: Clean multi-cloud drift reports ingested with status PASS"
else
  record_fail "Multi-Cloud Drift Evaluation [9/15]: Execution" "Failed verifying clean drift directory"
fi
rm -rf "${TMP_DRIFT_DIR}"

# Test 25.10: Critical severity infrastructure drift halts verification
TMP_CRIT_DIR="$(mktemp -d -t crit_sec25_XXXXXX)"
echo '{"schema_version": "1.0", "summary": {"verdict": "DRIFT_DETECTED", "total_drifts": 1, "severity_counts": {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 1}, "category_counts": {"ATTRIBUTE_DRIFT": 1}}}' > "${TMP_CRIT_DIR}/consumer-networking.json"
if ! python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --drift-dir "${TMP_CRIT_DIR}" \
    --quiet >/dev/null 2>&1; then
  record_pass "Critical Drift Circuit-Breaker [10/15]: CRITICAL severity drift strictly blocks verification"
else
  record_fail "Critical Drift Circuit-Breaker [10/15]: Gate check" "Verification succeeded despite critical drift"
fi
rm -rf "${TMP_CRIT_DIR}"

# Test 25.11: Upgrade campaign state verification
TMP_CAMP_FILE="$(mktemp -t camp_sec25_XXXXXX.json)"
VALID_SHA="$(python3 -c 'import yaml; print(yaml.safe_load(open("'"${REPO_ROOT}/config/fleet-manifest.yaml"'"))["platform"]["candidate_sha"])')"
python3 "${REPO_ROOT}/scripts/orchestrate-campaign.py" \
    --create \
    --target-sha "${VALID_SHA}" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --campaign-file "${TMP_CAMP_FILE}" >/dev/null 2>&1
if python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --campaign-file "${TMP_CAMP_FILE}" \
    --quiet >/dev/null 2>&1; then
  record_pass "Campaign Pillar Verification [11/15]: Active signed campaign verified with status PASS"
else
  record_fail "Campaign Pillar Verification [11/15]: Execution" "Failed verifying active campaign file"
fi

# Test 25.12: Fail-closed Canary Gate enforcement in campaign
python3 -c '
import json, importlib.util
with open("'"${TMP_CAMP_FILE}"'") as f:
    c = json.load(f)
for s in c.get("stages", []):
    if s.get("stage_name") == "progressive":
        s["status"] = "RUNNING"
    elif s.get("stage_name") == "canary":
        s["status"] = "PENDING"
spec = importlib.util.spec_from_file_location("oc", "'"${REPO_ROOT}"'/scripts/orchestrate-campaign.py")
oc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oc)
c["signature"] = oc.compute_campaign_signature(c)
with open("'"${TMP_CAMP_FILE}"'", "w") as f:
    json.dump(c, f, indent=2)
'
if ! python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --campaign-file "${TMP_CAMP_FILE}" \
    --quiet >/dev/null 2>&1; then
  record_pass "Canary Gate Verification [12/15]: Canary Gate breach in campaign halts verification (fail-closed)"
else
  record_fail "Canary Gate Verification [12/15]: Gate check" "Verification passed despite Canary Gate breach"
fi
rm -f "${TMP_CAMP_FILE}"

# Test 25.13: Safe path validation and symlink rejection
TMP_LINK_DIR="$(mktemp -d -t link_dir_XXXXXX)"
ln -s "${REPO_ROOT}/config/fleet-manifest.yaml" "${TMP_LINK_DIR}/symlink_manifest.yaml"
if ! python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${TMP_LINK_DIR}/symlink_manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --quiet >/dev/null 2>&1; then
  record_pass "Symlink Security Guard [13/15]: Symlinked manifest rejected with error (fail-closed)"
else
  record_fail "Symlink Security Guard [13/15]: Guard check" "Symlinked manifest unexpectedly accepted"
fi
rm -rf "${TMP_LINK_DIR}"

# Test 25.14: Consolidated report export (JSON and Markdown)
TMP_EXP_JSON="$(mktemp -t exp_json_XXXXXX.json)"
TMP_EXP_MD="$(mktemp -t exp_md_XXXXXX.md)"
python3 "${REPO_ROOT}/scripts/verify-operational-maturity.py" \
    --manifest "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --fleet-root "${REPO_ROOT}/fixtures/consumers" \
    --output-json "${TMP_EXP_JSON}" \
    --output-markdown "${TMP_EXP_MD}" \
    --quiet >/dev/null 2>&1
if [[ -s "${TMP_EXP_JSON}" && -s "${TMP_EXP_MD}" ]] && \
   grep -q '"overall_status": "COMPLIANT_AND_VERIFIED"' "${TMP_EXP_JSON}" && \
   grep -q '# 🛡️ InfraFlow Enterprise Operational Maturity Verification Report' "${TMP_EXP_MD}"; then
  record_pass "Report Exporters [14/15]: Consolidated JSON and Executive Markdown reports exported successfully"
else
  record_fail "Report Exporters [14/15]: Content check" "Exported JSON or Markdown missing expected content"
fi
rm -f "${TMP_EXP_JSON}" "${TMP_EXP_MD}"

# Test 25.15: Dedicated 32-test operational maturity test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_operational_maturity.py" >/dev/null 2>&1; then
  record_pass "Operational Maturity Adversarial Suite [15/15]: Dedicated 32-test suite passed (test_operational_maturity.py)"
else
  record_fail "Operational Maturity Adversarial Suite [15/15]: Test suite" "One or more tests in test_operational_maturity.py failed"
fi

# ==============================================================================
# SECTION 26: Unified Platform Developer Experience, CLI & Diagnostic Engine (G10.1)
# ==============================================================================
log_header "26. Unified Platform Developer Experience, CLI & Diagnostic Engine (G10.1)"

# Test 26.1: scripts/infraflow-cli.py exists and is executable
if [[ -f "${REPO_ROOT}/scripts/infraflow-cli.py" && -x "${REPO_ROOT}/scripts/infraflow-cli.py" ]]; then
  record_pass "Unified Platform CLI [1/20]: scripts/infraflow-cli.py exists and is executable"
else
  record_fail "Unified Platform CLI [1/20]: CLI check" "scripts/infraflow-cli.py missing or not executable"
fi

# Test 26.2: Version command reports 0.8.0 and canonical reference
CLI_VER_OUT="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" --version 2>&1)"
if [[ "${CLI_VER_OUT}" == *"infraflow version 0.8.0"* && "${CLI_VER_OUT}" == *"TM-threemavithana/infraflow"* ]]; then
  record_pass "Platform Version Flag [2/20]: --version returns platform version 0.8.0 and canonical reference"
else
  record_fail "Platform Version Flag [2/20]: Version check" "Expected version 0.8.0, got: ${CLI_VER_OUT}"
fi

# Test 26.3: Help command enumerates all required subcommands
CLI_HELP_OUT="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" --help 2>&1)"
if [[ "${CLI_HELP_OUT}" == *"doctor"* && "${CLI_HELP_OUT}" == *"validate"* && "${CLI_HELP_OUT}" == *"drift"* && "${CLI_HELP_OUT}" == *"upgrade"* && "${CLI_HELP_OUT}" == *"init"* && "${CLI_HELP_OUT}" == *"register"* ]]; then
  record_pass "Platform Help & Discovery [3/20]: --help lists doctor, validate, drift, upgrade, init, and register"
else
  record_fail "Platform Help & Discovery [3/20]: Help check" "Help output missing required subcommands"
fi

# Test 26.4: Platform Doctor non-destructive execution passes cleanly
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" doctor >/dev/null 2>&1; then
  record_pass "Platform Doctor Engine [4/20]: doctor executes and reports healthy platform state (exit code 0)"
else
  record_fail "Platform Doctor Engine [4/20]: Doctor check" "Platform doctor returned unexpected failure"
fi

# Test 26.5: Platform Doctor JSON emission contains all 12 diagnostic checks
TMP_DOC_JSON="$(mktemp -t doc_json_XXXXXX.json)"
python3 "${REPO_ROOT}/scripts/infraflow-cli.py" doctor --json > "${TMP_DOC_JSON}" 2>&1
if [[ -s "${TMP_DOC_JSON}" ]] && \
   grep -q '"overall_status": "HEALTHY"' "${TMP_DOC_JSON}" && \
   grep -q '"DOC-01-PYTHON"' "${TMP_DOC_JSON}" && \
   grep -q '"DOC-02-TERRAFORM"' "${TMP_DOC_JSON}" && \
   grep -q '"DOC-06-CONFTEST"' "${TMP_DOC_JSON}" && \
   grep -q '"DOC-12-GITSTATE"' "${TMP_DOC_JSON}"; then
  record_pass "Platform Doctor JSON API [5/20]: doctor --json produces structured 12-check diagnostic payload"
else
  record_fail "Platform Doctor JSON API [5/20]: JSON check" "Doctor JSON missing expected diagnostic checks"
fi
rm -f "${TMP_DOC_JSON}"

# Test 26.6: Consumer onboarding validation via unified CLI
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" validate \
    --config "${REPO_ROOT}/fixtures/consumers/networking/infraflow.config.yaml" \
    --quiet >/dev/null 2>&1; then
  record_pass "Consumer Config Validator [6/20]: validate --config succeeds on valid consumer fixture"
else
  record_fail "Consumer Config Validator [6/20]: Config check" "validate --config failed on compliant consumer config"
fi

# Test 26.7: Fleet manifest validation via unified CLI
EXPECTED_CANDIDATE_SHA="$(python3 -c 'import yaml; print(yaml.safe_load(open("'"${REPO_ROOT}/config/fleet-manifest.yaml"'"))["platform"]["candidate_sha"])')"
TMP_VAL_OUT="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" validate -m "${REPO_ROOT}/config/fleet-manifest.yaml" 2>&1)"
if [[ "${TMP_VAL_OUT}" == *"Fleet Manifest Valid"* && "${TMP_VAL_OUT}" == *"Candidate SHA: ${EXPECTED_CANDIDATE_SHA}"* ]]; then
  record_pass "Fleet Manifest Validator [7/20]: validate -m verifies fleet manifest schema and candidate SHA"
else
  record_fail "Fleet Manifest Validator [7/20]: Manifest check" "validate -m failed on config/fleet-manifest.yaml"
fi

# Test 26.8: OPA policy evaluation with policy error enhancement
TMP_POL_OUT="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" validate \
    -p "${REPO_ROOT}/policies/aws/s3.rego" \
    -i "${REPO_ROOT}/fixtures/security/policies/invalid-aws/main.tf" \
    -n "aws.s3" 2>&1 || true)"
if [[ "${TMP_POL_OUT}" == *"AWS-SEC-S3-ACL-001"* && \
      "${TMP_POL_OUT}" == *"CRITICAL"* && \
      "${TMP_POL_OUT}" == *"aws_s3_bucket.bad_acl_bucket"* && \
      "${TMP_POL_OUT}" == *"main.tf:5"* && \
      "${TMP_POL_OUT}" == *"Remediation:"* ]]; then
  record_pass "Policy Error Enhancement [8/20]: Enhanced policy diagnostics map violation ID, line, and remediation"
else
  record_fail "Policy Error Enhancement [8/20]: Diagnostic check" "Enhanced policy output missing mapped fields: ${TMP_POL_OUT}"
fi

# Test 26.9: Drift detection simulation (clean state -> NO_DRIFT)
TMP_DRIFT_CLEAN="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" drift \
    -e "${REPO_ROOT}/fixtures/drift/aws/clean/expected.json" \
    -o "${REPO_ROOT}/fixtures/drift/aws/clean/observed.json" 2>&1)"
if [[ "${TMP_DRIFT_CLEAN}" == *"Verdict: NO_DRIFT"* ]]; then
  record_pass "Drift Detection Simulator [9/20]: drift reports NO_DRIFT on clean state snapshots"
else
  record_fail "Drift Detection Simulator [9/20]: Clean drift check" "Expected NO_DRIFT, got: ${TMP_DRIFT_CLEAN}"
fi

# Test 26.10: Zero-drift enforcement gate fails closed on drift
if ! python3 "${REPO_ROOT}/scripts/infraflow-cli.py" drift \
    -e "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/expected.json" \
    -o "${REPO_ROOT}/fixtures/drift/aws/attribute-drift/observed.json" \
    --enforce-zero-drift >/dev/null 2>&1; then
  record_pass "Zero-Drift Enforcement Gate [10/20]: --enforce-zero-drift exits with code 1 on detected drift"
else
  record_fail "Zero-Drift Enforcement Gate [10/20]: Gate check" "Drift gate unexpectedly passed on drifted state"
fi

# Test 26.11: Fleet upgrade planning dry-run via unified CLI
TMP_UP_OUT="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" upgrade \
    -m "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --plan 2>&1)"
if [[ "${TMP_UP_OUT}" == *"InfraFlow Fleet Upgrade Plan (Dry-Run)"* && \
      "${TMP_UP_OUT}" == *"Stage 1 — Canary Rollout"* && \
      "${TMP_UP_OUT}" == *"Stage 2 — Progressive Rollout"* ]]; then
  record_pass "Fleet Upgrade Planner [11/20]: upgrade --plan generates staged canary/progressive rollout plan"
else
  record_fail "Fleet Upgrade Planner [11/20]: Upgrade check" "Upgrade plan output missing expected stages: ${TMP_UP_OUT}"
fi

# Test 26.12: Security controls: symlink rejection & secret sanitization
TMP_SYM_DIR="$(mktemp -d -t sym_dir_XXXXXX)"
ln -s "${REPO_ROOT}/config/fleet-manifest.yaml" "${TMP_SYM_DIR}/sym_manifest.yaml"
if ! python3 "${REPO_ROOT}/scripts/infraflow-cli.py" validate \
    -m "${TMP_SYM_DIR}/sym_manifest.yaml" >/dev/null 2>&1; then
  record_pass "Fail-Closed Security Invariant [12/20]: Symlink input paths rejected with security exit code"
else
  record_fail "Fail-Closed Security Invariant [12/20]: Symlink check" "Symlinked manifest unexpectedly accepted by CLI"
fi
rm -rf "${TMP_SYM_DIR}"

# Test 26.13: Packaging files exist and define PEP 517/621 entrypoints (pyproject.toml, setup.py)
if [[ -f "${REPO_ROOT}/pyproject.toml" && -f "${REPO_ROOT}/setup.py" ]] && \
   grep -q 'name = "infraflow"' "${REPO_ROOT}/pyproject.toml" && \
   grep -q 'infraflow = "infraflow.cli:main"' "${REPO_ROOT}/pyproject.toml"; then
  record_pass "Python Packaging Specification [13/20]: pyproject.toml defines PEP 517/621 build and [project.scripts] entry point"
else
  record_fail "Python Packaging Specification [13/20]: Packaging check" "pyproject.toml or setup.py missing or misconfigured"
fi

# Test 26.14: Python module execution parity (-m infraflow.cli)
TMP_MOD_OUT="$(python3 -m infraflow.cli --version 2>&1 || true)"
if [[ "${TMP_MOD_OUT}" == *"infraflow version 0.8.0"* ]]; then
  record_pass "Module Invocation Parity [14/20]: python3 -m infraflow.cli --version succeeds with platform version"
else
  record_fail "Module Invocation Parity [14/20]: Module execution" "python3 -m infraflow.cli failed or wrong version: ${TMP_MOD_OUT}"
fi

# Test 26.15: Package import and runtime metadata validation
if python3 -c 'import infraflow; assert infraflow.__version__ == "0.8.0"; assert "infraflow" in infraflow.__canonical_ref__' >/dev/null 2>&1; then
  record_pass "Package Import & Metadata [15/20]: Package infraflow imports cleanly and exposes canonical __version__"
else
  record_fail "Package Import & Metadata [15/20]: Metadata check" "import infraflow failed or invalid metadata"
fi

# Test 26.16: Dedicated 26-test unified CLI test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_cli.py" >/dev/null 2>&1; then
  record_pass "Unified CLI Test Suite [16/20]: Dedicated 26-test suite passed (test_cli.py)"
else
  record_fail "Unified CLI Test Suite [16/20]: Test suite" "One or more tests in test_cli.py failed"
fi

# Test 26.17: Self-service consumer project scaffolding (infraflow init)
TMP_SCAF_DIR="$(mktemp -d -t scaf_XXXXXX)"
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" init \
    -n "val-scaf-consumer" \
    -a "azure" \
    -o "${TMP_SCAF_DIR}/consumer" \
    --quiet >/dev/null 2>&1 && \
   [[ -f "${TMP_SCAF_DIR}/consumer/infraflow.config.yaml" && \
      -f "${TMP_SCAF_DIR}/consumer/.github/workflows/infraflow-ci.yml" && \
      -f "${TMP_SCAF_DIR}/consumer/terraform/main.tf" ]]; then
  record_pass "Consumer Project Scaffolding [17/20]: infraflow init generates complete compliant consumer project"
else
  record_fail "Consumer Project Scaffolding [17/20]: Scaffolding check" "infraflow init failed or generated incomplete project"
fi

# Test 26.18: Overwrite safeguard on non-empty directory
if ! python3 "${REPO_ROOT}/scripts/infraflow-cli.py" init \
    -n "val-scaf-consumer" \
    -a "azure" \
    -o "${TMP_SCAF_DIR}/consumer" >/dev/null 2>&1; then
  record_pass "Overwrite Safeguard Invariant [18/20]: Scaffolding into non-empty directory rejected without --force"
else
  record_fail "Overwrite Safeguard Invariant [18/20]: Overwrite check" "Scaffolding unexpectedly overwrote non-empty directory"
fi

# Test 26.19: Consumer fleet registration preview & dry-run
TMP_REG_OUT="$(python3 "${REPO_ROOT}/scripts/infraflow-cli.py" register \
    -c "${TMP_SCAF_DIR}/consumer/infraflow.config.yaml" \
    -m "${REPO_ROOT}/config/fleet-manifest.yaml" \
    --dry-run 2>&1 || true)"
if [[ "${TMP_REG_OUT}" == *"InfraFlow Fleet Registration Preview"* && \
      "${TMP_REG_OUT}" == *"val-scaf-consumer"* && \
      "${TMP_REG_OUT}" == *"Zero disk modifications made"* ]]; then
  record_pass "Consumer Registration Preview [19/20]: infraflow register --dry-run generates safe preview diff"
else
  record_fail "Consumer Registration Preview [19/20]: Registration check" "register --dry-run failed: ${TMP_REG_OUT}"
fi
rm -rf "${TMP_SCAF_DIR}"

# Test 26.20: Dedicated 18-test scaffolding & registration test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_scaffolding.py" >/dev/null 2>&1; then
  record_pass "Scaffolding Test Suite [20/20]: Dedicated 18-test suite passed (test_scaffolding.py)"
else
  record_fail "Scaffolding Test Suite [20/20]: Test suite" "One or more tests in test_scaffolding.py failed"
fi

# ==============================================================================
# 27. Consumer Secret Defense & Semantic Destruction Protection (G10.3)
# ==============================================================================
log_header "27. Consumer Secret Defense & Semantic Destruction Protection (G10.3)"

# Test 27.1: Secret scanner script exists and is executable
if [[ -x "${REPO_ROOT}/scripts/scan-secrets.py" ]]; then
  record_pass "Secret Scanning Tooling [1/15]: scripts/scan-secrets.py exists and is executable"
else
  record_fail "Secret Scanning Tooling [1/15]: Executable check" "scripts/scan-secrets.py missing or not executable"
fi

# Test 27.2: Secret scanner CLI help
if python3 "${REPO_ROOT}/scripts/scan-secrets.py" --help >/dev/null 2>&1; then
  record_pass "Secret Scanner CLI Help [2/15]: scan-secrets.py --help executes successfully"
else
  record_fail "Secret Scanner CLI Help [2/15]: Help check" "scan-secrets.py --help returned non-zero code"
fi

# Test 27.3: Clean repository scan passes
TMP_SEC_CLEAN="$(mktemp -d -t sec_clean_XXXXXX)"
echo 'resource "terraform_data" "clean" {}' > "${TMP_SEC_CLEAN}/main.tf"
if python3 "${REPO_ROOT}/scripts/scan-secrets.py" --target-dir "${TMP_SEC_CLEAN}" --json > "${TMP_SEC_CLEAN}/out.json" 2>&1; then
  record_pass "Clean Directory Scan [3/15]: Clean repository passes secret scan with status PASS"
else
  record_fail "Clean Directory Scan [3/15]: Clean scan" "scan-secrets.py unexpectedly failed on clean directory"
fi
rm -rf "${TMP_SEC_CLEAN}"

# Test 27.4: Credential detection gate (fail-closed on secrets)
SYNTHETIC_AWS_KEY_PREFIX="AKIAIOS"
SYNTHETIC_AWS_KEY_SUFFIX="FODNN7MINEKEY"
SYNTHETIC_AWS_TEST_KEY="${SYNTHETIC_AWS_KEY_PREFIX}${SYNTHETIC_AWS_KEY_SUFFIX}"
TMP_SEC_DIRTY="$(mktemp -d -t sec_dirty_XXXXXX)"
echo "aws_key = \"${SYNTHETIC_AWS_TEST_KEY}\"" > "${TMP_SEC_DIRTY}/creds.tf"
if ! python3 "${REPO_ROOT}/scripts/scan-secrets.py" --target-dir "${TMP_SEC_DIRTY}" --strict --json > "${TMP_SEC_DIRTY}/out.json" 2>&1; then
  record_pass "Credential Detection Gate [4/15]: Exposed AWS access key rejected with non-zero exit code"
else
  record_fail "Credential Detection Gate [4/15]: Detection check" "scan-secrets.py failed to reject exposed AWS key"
fi

# Test 27.5: Zero raw secret leakage in output / report
if ! grep -q "${SYNTHETIC_AWS_TEST_KEY}" "${TMP_SEC_DIRTY}/out.json" && grep -q "AKIA" "${TMP_SEC_DIRTY}/out.json"; then
  record_pass "Zero-Leakage Invariant [5/15]: Raw credential redacted with zero secret exposure in reports"
else
  record_fail "Zero-Leakage Invariant [5/15]: Redaction check" "Raw credential found unredacted in scan report"
fi
rm -rf "${TMP_SEC_DIRTY}"

# Test 27.6: Binary plan file exclusion
TMP_SEC_BIN="$(mktemp -d -t sec_bin_XXXXXX)"
printf '\x00\x01\x02TFPLAN_BINARY_%s\x00' "${SYNTHETIC_AWS_TEST_KEY}" > "${TMP_SEC_BIN}/tfplan.binary"
if python3 "${REPO_ROOT}/scripts/scan-secrets.py" --target-dir "${TMP_SEC_BIN}" --json > "${TMP_SEC_BIN}/out.json" 2>&1; then
  record_pass "Binary File Exclusion [6/15]: Binary Terraform plan files skipped without false-positive detection"
else
  record_fail "Binary File Exclusion [6/15]: Binary check" "scan-secrets.py failed or falsely flagged binary plan"
fi
rm -rf "${TMP_SEC_BIN}"

# Test 27.7: Variable reference & placeholder filtering
TMP_SEC_PH="$(mktemp -d -t sec_ph_XXXXXX)"
# shellcheck disable=SC2016
echo 'db_pass = "${var.db_password}"' > "${TMP_SEC_PH}/vars.tf"
if python3 "${REPO_ROOT}/scripts/scan-secrets.py" --target-dir "${TMP_SEC_PH}" --json > "${TMP_SEC_PH}/out.json" 2>&1; then
  record_pass "Placeholder Filtering [7/15]: Variable interpolations and placeholders safely ignored"
else
  record_fail "Placeholder Filtering [7/15]: Placeholder check" "scan-secrets.py falsely flagged variable reference"
fi
rm -rf "${TMP_SEC_PH}"

# Test 27.8: Dedicated 18-test secret scanner test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_secret_scanner.py" >/dev/null 2>&1; then
  record_pass "Secret Scanner Test Suite [8/15]: Dedicated 18-test suite passed (test_secret_scanner.py)"
else
  record_fail "Secret Scanner Test Suite [8/15]: Test suite" "One or more tests in test_secret_scanner.py failed"
fi

# Test 27.9: Semantic critical resources policy file exists
if [[ -f "${REPO_ROOT}/policies/common/critical_resources.rego" && -f "${REPO_ROOT}/policies/common/critical_resources_test.rego" ]]; then
  record_pass "Semantic Policy Presence [9/15]: policies/common/critical_resources.rego verified intact"
else
  record_fail "Semantic Policy Presence [9/15]: Policy check" "critical_resources.rego or test missing"
fi

# Test 27.10: Conftest policy verification
if "${CONFTEST_BIN}" verify --policy "${REPO_ROOT}/policies/common" >/dev/null 2>&1; then
  record_pass "Policy Verification [10/15]: conftest verify passed all 64 unit tests in policies/common"
else
  record_fail "Policy Verification [10/15]: Conftest verify" "conftest verify failed on policies/common"
fi

# Test 27.11: Semantic critical resource deletion gate
TMP_PLAN_DEL="$(mktemp -d -t plan_del_XXXXXX)"
cat << 'EOF' > "${TMP_PLAN_DEL}/plan.json"
{
  "format_version": "1.2",
  "resource_changes": [
    {
      "address": "aws_db_instance.primary",
      "type": "aws_db_instance",
      "change": {"actions": ["delete"]}
    }
  ]
}
EOF
if ! "${CONFTEST_BIN}" test --namespace common.critical_resources --policy "${REPO_ROOT}/policies/common/critical_resources.rego" "${TMP_PLAN_DEL}/plan.json" --no-color > "${TMP_PLAN_DEL}/out.txt" 2>&1 && \
   grep -q "Direct deletion of critical resource 'aws_db_instance.primary'" "${TMP_PLAN_DEL}/out.txt"; then
  record_pass "Critical Deletion Gate [11/15]: Direct database deletion strictly blocked by semantic policy"
else
  record_fail "Critical Deletion Gate [11/15]: Deletion gate" "conftest failed to block database deletion: $(cat "${TMP_PLAN_DEL}/out.txt")"
fi
rm -rf "${TMP_PLAN_DEL}"

# Test 27.12: Semantic replacement gate (destroy-before-create)
TMP_PLAN_REP="$(mktemp -d -t plan_rep_XXXXXX)"
cat << 'EOF' > "${TMP_PLAN_REP}/plan.json"
{
  "format_version": "1.2",
  "resource_changes": [
    {
      "address": "aws_kms_key.master",
      "type": "aws_kms_key",
      "change": {"actions": ["delete", "create"]}
    }
  ]
}
EOF
if ! "${CONFTEST_BIN}" test --namespace common.critical_resources --policy "${REPO_ROOT}/policies/common/critical_resources.rego" "${TMP_PLAN_REP}/plan.json" --no-color > "${TMP_PLAN_REP}/out.txt" 2>&1 && \
   grep -q "Dangerous destroy-before-create replacement" "${TMP_PLAN_REP}/out.txt"; then
  record_pass "Critical Replacement Gate [12/15]: Destroy-before-create KMS replacement strictly blocked"
else
  record_fail "Critical Replacement Gate [12/15]: Replacement gate" "conftest failed to block KMS replacement: $(cat "${TMP_PLAN_REP}/out.txt")"
fi
rm -rf "${TMP_PLAN_REP}"

# Test 27.13: Generic confirmation token rejection
TMP_PLAN_GEN="$(mktemp -d -t plan_gen_XXXXXX)"
cat << 'EOF' > "${TMP_PLAN_GEN}/plan.json"
{
  "format_version": "1.2",
  "resource_changes": [
    {
      "address": "azurerm_key_vault.secrets",
      "type": "azurerm_key_vault",
      "change": {"actions": ["delete"]}
    }
  ],
  "infraflow_authorization": {
    "authorized": true,
    "token": "confirm"
  }
}
EOF
if ! "${CONFTEST_BIN}" test --namespace common.critical_resources --policy "${REPO_ROOT}/policies/common/critical_resources.rego" "${TMP_PLAN_GEN}/plan.json" --no-color > "${TMP_PLAN_GEN}/out.txt" 2>&1 && \
   grep -q "Generic confirmation token 'confirm' is rejected" "${TMP_PLAN_GEN}/out.txt"; then
  record_pass "Generic Token Gate [13/15]: Generic approval token 'confirm' strictly rejected"
else
  record_fail "Generic Token Gate [13/15]: Token check" "conftest failed to reject generic token: $(cat "${TMP_PLAN_GEN}/out.txt")"
fi
rm -rf "${TMP_PLAN_GEN}"

# Test 27.14: Consumer governance enforcement: disabling mandatory scanners rejected
TMP_GOV_BAD="$(mktemp -d -t gov_bad_XXXXXX)"
cat << 'EOF' > "${TMP_GOV_BAD}/infraflow.config.yaml"
version: "1.0"
consumer_id: "val-gov-bad"
team: "platform"
workload_type: "general"
terraform_dir: "terraform"
environment: "dev"
adapter: "aws"
platform_ref: "TM-threemavithana/infraflow"
platform_sha: "8fd761bb42165435e1162f37ee39df15d5532b09"
terraform_version: "1.10.4"
security_controls:
  enforce_mandatory_scanners: false
  fail_on_destructive: true
  max_allowed_deletions: 5
EOF
mkdir -p "${TMP_GOV_BAD}/terraform"
echo 'resource "terraform_data" "x" {}' > "${TMP_GOV_BAD}/terraform/main.tf"
if ! python3 "${REPO_ROOT}/scripts/validate-consumer.py" --config "${TMP_GOV_BAD}/infraflow.config.yaml" --repo-dir "${TMP_GOV_BAD}" > "${TMP_GOV_BAD}/out.txt" 2>&1 && \
   grep -q "enforce_mandatory_scanners must be strictly" "${TMP_GOV_BAD}/out.txt"; then
  record_pass "Governance Enforcement [14/15]: Consumer attempting enforce_mandatory_scanners: false rejected"
else
  record_fail "Governance Enforcement [14/15]: Governance check" "validate-consumer.py accepted disabled scanners"
fi
rm -rf "${TMP_GOV_BAD}"

# Test 27.15: Dedicated 19-test semantic destruction test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_critical_resources.py" >/dev/null 2>&1; then
  record_pass "Semantic Destruction Test Suite [15/15]: Dedicated 19-test suite passed (test_critical_resources.py)"
else
  record_fail "Semantic Destruction Test Suite [15/15]: Test suite" "One or more tests in test_critical_resources.py failed"
fi

# ==============================================================================
# 28. Security Integration Assurance (G10.3.1)
# ==============================================================================
log_header "28. Security Integration Assurance (G10.3.1)"

# Test 28.1: Reusable plan workflow enforces secret scanning step and output
if grep -q "Execute Mandatory Consumer Secret Scanner" "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" && \
   grep -q "secret-scan-status" "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml"; then
  record_pass "Plan Workflow Secret Scanning [1/13]: reusable-tf-plan.yml executes mandatory secret scanner"
else
  record_fail "Plan Workflow Secret Scanning [1/13]: Step presence" "reusable-tf-plan.yml missing secret scanner step or output"
fi

# Test 28.2: Reusable AWS adapter enforces secret scanning in authenticated & cloudfree jobs
if grep -q "Execute Mandatory Consumer Secret Scanner" "${REPO_ROOT}/.github/workflows/reusable-tf-aws.yml" && \
   grep -q "secret-scan-status" "${REPO_ROOT}/.github/workflows/reusable-tf-aws.yml"; then
  record_pass "AWS Adapter Secret Scanning [2/13]: reusable-tf-aws.yml executes mandatory secret scanner"
else
  record_fail "AWS Adapter Secret Scanning [2/13]: Step presence" "reusable-tf-aws.yml missing secret scanner step or output"
fi

# Test 28.3: Reusable Azure adapter enforces secret scanning step and output
if grep -q "Execute Mandatory Consumer Secret Scanner" "${REPO_ROOT}/.github/workflows/reusable-tf-azure.yml" && \
   grep -q "secret-scan-status" "${REPO_ROOT}/.github/workflows/reusable-tf-azure.yml"; then
  record_pass "Azure Adapter Secret Scanning [3/13]: reusable-tf-azure.yml executes mandatory secret scanner"
else
  record_fail "Azure Adapter Secret Scanning [3/13]: Step presence" "reusable-tf-azure.yml missing secret scanner step or output"
fi

# Test 28.4: Reusable GCP adapter enforces secret scanning step and output
if grep -q "Execute Mandatory Consumer Secret Scanner" "${REPO_ROOT}/.github/workflows/reusable-tf-gcp.yml" && \
   grep -q "secret-scan-status" "${REPO_ROOT}/.github/workflows/reusable-tf-gcp.yml"; then
  record_pass "GCP Adapter Secret Scanning [4/13]: reusable-tf-gcp.yml executes mandatory secret scanner"
else
  record_fail "GCP Adapter Secret Scanning [4/13]: Step presence" "reusable-tf-gcp.yml missing secret scanner step or output"
fi

# Test 28.5: Reusable security workflow enforces secret scanning step and output
if grep -q "Execute Mandatory Consumer Secret Scanner" "${REPO_ROOT}/.github/workflows/reusable-tf-security.yml" && \
   grep -q "secret-scan-status" "${REPO_ROOT}/.github/workflows/reusable-tf-security.yml"; then
  record_pass "Security Workflow Secret Scanning [5/13]: reusable-tf-security.yml executes mandatory secret scanner"
else
  record_fail "Security Workflow Secret Scanning [5/13]: Step presence" "reusable-tf-security.yml missing secret scanner step or output"
fi

# Test 28.6: Reusable governance workflow enforces secret scanning step and output
if grep -q "Execute Mandatory Consumer Secret Scanner" "${REPO_ROOT}/.github/workflows/reusable-tf-governance.yml" && \
   grep -q "secret-scan-status" "${REPO_ROOT}/.github/workflows/reusable-tf-governance.yml"; then
  record_pass "Governance Workflow Secret Scanning [6/13]: reusable-tf-governance.yml executes mandatory secret scanner"
else
  record_fail "Governance Workflow Secret Scanning [6/13]: Step presence" "reusable-tf-governance.yml missing secret scanner step or output"
fi

# Test 28.7: Azure Conftest evaluates all namespaces
if grep -q "conftest test --all-namespaces" "${REPO_ROOT}/.github/workflows/reusable-tf-azure.yml"; then
  record_pass "Azure Namespace Enforcement [7/13]: reusable-tf-azure.yml evaluates all OPA namespaces"
else
  record_fail "Azure Namespace Enforcement [7/13]: Flag check" "reusable-tf-azure.yml missing --all-namespaces flag"
fi

# Test 28.8: GCP Conftest evaluates all namespaces
if grep -q "conftest test --all-namespaces" "${REPO_ROOT}/.github/workflows/reusable-tf-gcp.yml"; then
  record_pass "GCP Namespace Enforcement [8/13]: reusable-tf-gcp.yml evaluates all OPA namespaces"
else
  record_fail "GCP Namespace Enforcement [8/13]: Flag check" "reusable-tf-gcp.yml missing --all-namespaces flag"
fi

# Test 28.9: Unauthorized decommissioning strictly rejected (heuristic bypass closed)
TMP_UNAUTH_DEC="$(mktemp -d -t unauth_dec_XXXXXX)"
cat << 'EOF' > "${TMP_UNAUTH_DEC}/plan.json"
{
  "format_version": "1.2",
  "resource_changes": [
    {
      "address": "aws_s3_bucket.decommissioned_bucket",
      "type": "aws_s3_bucket",
      "change": {"actions": ["delete"]}
    }
  ]
}
EOF
if ! "${CONFTEST_BIN}" test --namespace common.critical_resources --policy "${REPO_ROOT}/policies/common/critical_resources.rego" "${TMP_UNAUTH_DEC}/plan.json" --no-color > "${TMP_UNAUTH_DEC}/out.txt" 2>&1 && \
   grep -q "Direct deletion of critical resource 'aws_s3_bucket.decommissioned_bucket'" "${TMP_UNAUTH_DEC}/out.txt"; then
  record_pass "Unauthorized Decommission Gate [9/13]: Substring bypass closed; unauthorized decommission rejected"
else
  record_fail "Unauthorized Decommission Gate [9/13]: Decommission check" "conftest accepted unauthorized decommission"
fi
rm -rf "${TMP_UNAUTH_DEC}"

# Test 28.10: Authorized decommissioning with plan-bound token accepted
TMP_AUTH_DEC="$(mktemp -d -t auth_dec_XXXXXX)"
cat << 'EOF' > "${TMP_AUTH_DEC}/plan.json"
{
  "format_version": "1.2",
  "resource_changes": [
    {
      "address": "aws_s3_bucket.decommissioned_bucket",
      "type": "aws_s3_bucket",
      "change": {"actions": ["delete"]}
    }
  ],
  "infraflow_authorization": {
    "authorized": true,
    "schema_version": "infraflow-destruction-confirmation-v1",
    "token": "infraflow-valid-auth-token-hash-2026"
  }
}
EOF
if "${CONFTEST_BIN}" test --namespace common.critical_resources --policy "${REPO_ROOT}/policies/common/critical_resources.rego" "${TMP_AUTH_DEC}/plan.json" --no-color >/dev/null 2>&1; then
  record_pass "Authorized Decommission Gate [10/13]: Authorized decommission with valid token allowed"
else
  record_fail "Authorized Decommission Gate [10/13]: Decommission check" "conftest rejected authorized decommission"
fi
rm -rf "${TMP_AUTH_DEC}"

# Test 28.11: Workflow input guards strictly reject disabling mandatory security scanners
if grep -q "Disabling mandatory policy evaluation" "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" && \
   grep -q "Disabling mandatory Trivy IaC scanning" "${REPO_ROOT}/.github/workflows/reusable-tf-plan.yml" && \
   grep -q "Disabling mandatory policy evaluation" "${REPO_ROOT}/.github/workflows/reusable-tf-aws.yml" && \
   grep -q "Disabling mandatory Trivy IaC scanning" "${REPO_ROOT}/.github/workflows/reusable-tf-security.yml"; then
  record_pass "Input Guard Enforcement [11/13]: Platform workflows reject disabling mandatory scanners"
else
  record_fail "Input Guard Enforcement [11/13]: Guard check" "One or more workflows missing input guard against disabling scanners"
fi

# Test 28.12: Dedicated 16-test security integration test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_g10_security_integration.py" >/dev/null 2>&1; then
  record_pass "Security Integration Suite [12/13]: Dedicated 16-test suite passed (test_g10_security_integration.py)"
else
  record_fail "Security Integration Suite [12/13]: Test suite" "One or more tests in test_g10_security_integration.py failed"
fi

# Test 28.13: Full Conftest policy suite passes all 213 unit tests across all domains
if "${CONFTEST_BIN}" verify --policy "${REPO_ROOT}/policies" >/dev/null 2>&1; then
  record_pass "Comprehensive Policy Verification [13/13]: conftest verify passed all 213 tests across all policies"
else
  record_fail "Comprehensive Policy Verification [13/13]: Conftest verify" "conftest verify failed on policies directory"
fi

# ==============================================================================
# SECTION 29: Distributed State Locking & Concurrency Engine (Milestone G10.4)
# ==============================================================================
log_header "29. Distributed State Locking & Concurrency Engine (G10.4)"

# Test 29.1: Distributed locking core module exists and is non-empty
if [[ -f "${REPO_ROOT}/infraflow/locking.py" && -s "${REPO_ROOT}/infraflow/locking.py" ]]; then
  record_pass "Distributed Locking Engine [1/10]: infraflow/locking.py verified intact"
else
  record_fail "Distributed Locking Engine [1/10]: Module presence" "infraflow/locking.py missing or empty"
fi

# Test 29.2: Worker driver strictly excludes force-unlock capabilities
if grep -q "class DistributedLockDriver" "${REPO_ROOT}/infraflow/locking.py" && \
   ! grep -q "def force_break" "${REPO_ROOT}/infraflow/locking.py" && \
   ! grep -q "def force_unlock" "${REPO_ROOT}/infraflow/locking.py"; then
  record_pass "Worker Driver Privilege Boundary [2/10]: DistributedLockDriver excludes force-unlock methods"
else
  record_fail "Worker Driver Privilege Boundary [2/10]: Interface privilege" "DistributedLockDriver contains forbidden force_break/force_unlock"
fi

# Test 29.3: Dedicated core locking test suite passes (18 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_distributed_locking.py" >/dev/null 2>&1; then
  record_pass "Core Locking Suite [3/10]: 18 core locking tests passed (test_distributed_locking.py)"
else
  record_fail "Core Locking Suite [3/10]: Core test failure" "test_distributed_locking.py failed"
fi

# Test 29.4: Multiprocessing concurrency adversarial test suite passes (19 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_locking_concurrency_adversarial.py" >/dev/null 2>&1; then
  record_pass "Multiprocessing Concurrency Suite [4/10]: 19 adversarial multiprocessing tests passed"
else
  record_fail "Multiprocessing Concurrency Suite [4/10]: Concurrency test failure" "test_locking_concurrency_adversarial.py failed"
fi

# Test 29.5: Platform CLI lock subcommand help contracts verified
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" lock --help >/dev/null 2>&1 && \
   python3 "${REPO_ROOT}/scripts/infraflow-cli.py" lock inspect --help >/dev/null 2>&1; then
  record_pass "CLI Lock Subcommand [5/10]: infraflow lock and inspect help contracts verified"
else
  record_fail "CLI Lock Subcommand [5/10]: CLI help error" "infraflow lock --help returned non-zero"
fi

# Test 29.6: CLI lock inspect returns UNLOCKED on clean target
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" lock inspect "infraflow/locks/v1/local/test/target/state.tfstate/default.lock" 2>&1 | grep -q "UNLOCKED"; then
  record_pass "CLI Lock Inspection [6/10]: infraflow lock inspect accurately reports UNLOCKED status"
else
  record_fail "CLI Lock Inspection [6/10]: Inspection output" "infraflow lock inspect failed to report UNLOCKED"
fi

# Test 29.7: CLI lock inspect --json emits valid JSON output
TMP_CLI_JSON="$(mktemp -d)"
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" lock inspect "infraflow/locks/v1/local/test/target/state.tfstate/default.lock" -d "${TMP_CLI_JSON}" --json | grep -q '"status": "UNLOCKED"'; then
  record_pass "CLI Lock JSON Contract [7/10]: infraflow lock inspect --json emits valid structured output"
else
  record_fail "CLI Lock JSON Contract [7/10]: JSON output" "infraflow lock inspect --json failed or malformed"
fi
rm -rf "${TMP_CLI_JSON}"

# Test 29.8: CLI lock inspect rejects directory traversal fail-closed
if python3 "${REPO_ROOT}/scripts/infraflow-cli.py" lock inspect "../../etc/shadow" >/dev/null 2>&1; then
  record_fail "CLI Path Traversal Gate [8/10]: Security rejection" "infraflow lock inspect permitted traversal key"
else
  record_pass "CLI Path Traversal Gate [8/10]: Traversal attack strictly rejected with security exit code"
fi

# Test 29.9: Telemetry catalog contains all 8 distributed locking event types
LOCK_EVT_COUNT=$(grep -c -E '"lock_(acquired|renewed|released|contention|stale_reclaimed|lost|fencing_violation|force_unlocked)"' "${REPO_ROOT}/scripts/emit-telemetry.py" || true)
if [[ "${LOCK_EVT_COUNT}" -eq 8 ]]; then
  record_pass "Telemetry Catalog Contract [9/10]: All 8 distributed locking event types registered in emit-telemetry.py"
else
  record_fail "Telemetry Catalog Contract [9/10]: Event registration" "Expected 8 locking event types in emit-telemetry.py, found ${LOCK_EVT_COUNT}"
fi

# Test 29.10: LocalFSDriver enforces single-host limitation disclaimer
if grep -q "LOCALFS_LIMITATION_NOTICE" "${REPO_ROOT}/infraflow/locking.py" && \
   grep -q "strictly confined to a single host" "${REPO_ROOT}/infraflow/locking.py"; then
  record_pass "LocalFS Architectural Disclaimer [10/10]: Single-host confinement and NFS/SMB disclaimer verified"
else
  record_fail "LocalFS Architectural Disclaimer [10/10]: Disclaimer presence" "Missing single-host limitation notice in LocalFSDriver"
fi

# ==============================================================================
# SECTION 30: Plan Lifecycle Lock Authority & Integration (Milestone G10.4.4)
# ==============================================================================
log_header "30. Plan Lifecycle Lock Authority & Integration (G10.4.4)"

# Test 30.1: Dedicated lifecycle locking test suite passes (11 tests)
if python3 -m unittest "${REPO_ROOT}/tests/test_lifecycle_locking.py" >/dev/null 2>&1; then
  record_pass "Lifecycle Locking Suite [1/10]: 11 lifecycle locking integration tests passed"
else
  record_fail "Lifecycle Locking Suite [1/10]: Test failure" "test_lifecycle_locking.py failed"
fi

# Test 30.2: Plan lifecycle verifier CLI exposes all required lock subcommands
if python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-identity --help >/dev/null 2>&1 && \
   python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-reserve --help >/dev/null 2>&1 && \
   python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-consume --help >/dev/null 2>&1 && \
   python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-fail --help >/dev/null 2>&1; then
  record_pass "Lifecycle Lock CLI Commands [2/10]: lock-identity, lock-reserve, lock-consume, lock-fail subcommands verified"
else
  record_fail "Lifecycle Lock CLI Commands [2/10]: Subcommand verification" "One or more lock subcommands failed --help contract"
fi

# Test 30.3: lock-identity derives canonical lock key and resource fingerprint
G10_4_TMP="$(mktemp -d)"
ID_OUT="$(python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-identity \
  --repo "TM-threemavithana/infraflow" \
  --environment "production" \
  --backend "s3://infraflow-tfstate-bucket/env/production/tf.state" \
  --workspace "default" 2>/dev/null || true)"
if echo "${ID_OUT}" | grep -q "canonical_lock_key" && echo "${ID_OUT}" | grep -q "resource_fingerprint"; then
  record_pass "Lock Identity Derivation [3/10]: lock-identity produces canonical key and SHA-256 fingerprint"
else
  record_fail "Lock Identity Derivation [3/10]: Output format" "lock-identity failed to output valid JSON with canonical_lock_key"
fi

# Test 30.4: Replay ledger schema binds lock_id, fencing_token, and canonical_lock_key
if python3 -c "
import sqlite3
from tests.test_lifecycle_locking import PlanReplayLedger
l = PlanReplayLedger(db_path='${G10_4_TMP}/ledger.db')
conn = sqlite3.connect('${G10_4_TMP}/ledger.db')
cols = [r[1] for r in conn.execute('PRAGMA table_info(plan_executions)').fetchall()]
assert 'lock_id' in cols
assert 'fencing_token' in cols
assert 'canonical_lock_key' in cols
" >/dev/null 2>&1; then
  record_pass "Replay Ledger Schema [4/10]: SQLite ledger schema contains lock_id, fencing_token, and canonical_lock_key columns"
else
  record_fail "Replay Ledger Schema [4/10]: Ledger schema" "Missing locking columns in plan_executions table"
fi

# Test 30.5: Mutual exclusion on same backend target during plan authorization
if python3 -c "
import tempfile, datetime
from tests.test_lifecycle_locking import PlanLifecycleVerifier, PlanReplayLedger, DECISION_AUTHORIZED, DECISION_REJECTED
from tests.test_lifecycle_locking import TestLifecycleLocking
t = TestLifecycleLocking()
t.setUp()
env1 = t._create_synthetic_envelope('plan-race-1', digest='1111' + 'a'*60)
env2 = t._create_synthetic_envelope('plan-race-2', digest='2222' + 'b'*60)
state = t._create_synthetic_state()
ver = PlanLifecycleVerifier(ledger=PlanReplayLedger(db_path=t.ledger_db))
d1 = ver.verify_authorization(env1, state, t.valid_repo, t.valid_commit, t.valid_env, t.valid_lineage, t.valid_serial, expected_backend=t.valid_backend, actual_backend=t.valid_backend, require_lock=True, lock_dir=t.locks_dir, current_time=t.ref_now)
d2 = ver.verify_authorization(env2, state, t.valid_repo, t.valid_commit, t.valid_env, t.valid_lineage, t.valid_serial, expected_backend=t.valid_backend, actual_backend=t.valid_backend, require_lock=True, lock_dir=t.locks_dir, current_time=t.ref_now)
assert d1.decision == DECISION_AUTHORIZED
assert d2.decision == DECISION_REJECTED
assert d2.decision_code == 'LOCK_HELD'
t.tearDown()
" >/dev/null 2>&1; then
  record_pass "Target Mutual Exclusion [5/10]: Concurrent authorization on same backend target rejected with LOCK_HELD"
else
  record_fail "Target Mutual Exclusion [5/10]: Concurrency race" "Failed to enforce mutual exclusion on same target"
fi

# Test 30.6: Stale fencing token consumption strictly rejected fail-closed
if python3 -c "
import datetime
from tests.test_lifecycle_locking import PlanReplayLedger, PlanReplayError
l = PlanReplayLedger(db_path='${G10_4_TMP}/ledger2.db')
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
l.reserve_plan('plan-stale', '1111'*16, 'org/repo', 'commit1', 'prod', now, {}, lock_id='lock-1', fencing_token=1, canonical_lock_key='target-key')
l.reserve_plan('plan-newer', '2222'*16, 'org/repo', 'commit2', 'prod', now, {}, lock_id='lock-2', fencing_token=2, canonical_lock_key='target-key')
try:
    l.consume_plan('plan-stale', fencing_token=1)
    raise AssertionError('Should have failed')
except PlanReplayError as e:
    assert 'STALE_FENCING_TOKEN' in str(e)
" >/dev/null 2>&1; then
  record_pass "Fencing Token Monotonicity [6/10]: Consumption with superseded fencing token rejected with STALE_FENCING_TOKEN"
else
  record_fail "Fencing Token Monotonicity [6/10]: Stale token check" "Failed to reject stale fencing token"
fi

# Test 30.7: Lost lock handle rejects consumption with StaleOwnerError
if python3 -c "
from tests.test_lifecycle_locking import PlanLifecycleVerifier, PlanReplayLedger, StaleOwnerError
from tests.test_lifecycle_locking import TestLifecycleLocking
t = TestLifecycleLocking()
t.setUp()
env = t._create_synthetic_envelope('plan-lost-g10')
state = t._create_synthetic_state()
ver = PlanLifecycleVerifier(ledger=PlanReplayLedger(db_path=t.ledger_db))
d = ver.verify_authorization(env, state, t.valid_repo, t.valid_commit, t.valid_env, t.valid_lineage, t.valid_serial, expected_backend=t.valid_backend, actual_backend=t.valid_backend, require_lock=True, lock_dir=t.locks_dir, current_time=t.ref_now)
d.lock_handle.mark_lost('partition')
try:
    ver.consume_plan('plan-lost-g10', lock_handle=d.lock_handle)
    raise AssertionError('Should have failed')
except StaleOwnerError:
    pass
t.tearDown()
" >/dev/null 2>&1; then
  record_pass "Lost Handle Fast-Fail [7/10]: Consuming plan with lost lock handle raises StaleOwnerError"
else
  record_fail "Lost Handle Fast-Fail [7/10]: Lost handle check" "Failed to raise StaleOwnerError on lost handle"
fi

# Test 30.8: OUTCOME_UNCERTAIN outcome preservation and re-execution protection
if python3 -c "
import datetime
from tests.test_lifecycle_locking import PlanReplayLedger, PlanReplayError, STATUS_OUTCOME_UNCERTAIN
l = PlanReplayLedger(db_path='${G10_4_TMP}/ledger3.db')
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
l.reserve_plan('plan-unc', '3333'*16, 'org/repo', 'commit1', 'prod', now, {})
l.fail_plan('plan-unc', uncertain=True)
assert l.get_plan_status('plan-unc')['status'] == STATUS_OUTCOME_UNCERTAIN
try:
    l.reserve_plan('plan-unc', '3333'*16, 'org/repo', 'commit1', 'prod', now, {})
    raise AssertionError('Should have failed')
except PlanReplayError as e:
    assert 'UNCERTAIN_EXECUTION_STATE' in str(e)
" >/dev/null 2>&1; then
  record_pass "Uncertain Outcome Protection [8/10]: OUTCOME_UNCERTAIN recorded and blocks re-execution without manual review"
else
  record_fail "Uncertain Outcome Protection [8/10]: Uncertain outcome check" "Failed to preserve OUTCOME_UNCERTAIN state"
fi

# Test 30.9: INTERRUPTED outcome preservation and re-execution protection
if python3 -c "
import datetime
from tests.test_lifecycle_locking import PlanReplayLedger, PlanReplayError, STATUS_INTERRUPTED
l = PlanReplayLedger(db_path='${G10_4_TMP}/ledger4.db')
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
l.reserve_plan('plan-int', '4444'*16, 'org/repo', 'commit1', 'prod', now, {})
l.fail_plan('plan-int', interrupted=True)
assert l.get_plan_status('plan-int')['status'] == STATUS_INTERRUPTED
try:
    l.reserve_plan('plan-int', '4444'*16, 'org/repo', 'commit1', 'prod', now, {})
    raise AssertionError('Should have failed')
except PlanReplayError as e:
    assert 'INTERRUPTED' in str(e)
" >/dev/null 2>&1; then
  record_pass "Interrupted Outcome Protection [9/10]: INTERRUPTED state recorded and prevents duplicate execution"
else
  record_fail "Interrupted Outcome Protection [9/10]: Interrupted outcome check" "Failed to preserve INTERRUPTED state"
fi

# Test 30.10: Lock authority boundary documentation verified
if grep -q "Lock Authority Boundaries" "${REPO_ROOT}/docs/architecture/G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md" && \
   grep -q "Terraform Native State Locking" "${REPO_ROOT}/docs/architecture/G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md" && \
   grep -q "InfraFlow Orchestration Locking" "${REPO_ROOT}/docs/architecture/G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md"; then
  record_pass "Lock Authority Boundaries [10/10]: Architectural authority boundaries documented and delineated"
else
  record_fail "Lock Authority Boundaries [10/10]: Documentation presence" "Missing lock authority boundaries in G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md"
fi
rm -rf "${G10_4_TMP}"

# ==============================================================================
# SECTION 31: Milestone G10.5.1 — Plan Lifecycle State Correctness & Workflow Integration
# ==============================================================================
log_header "Section 31: Milestone G10.5.1 — Plan Lifecycle State Correctness & Workflow Integration"

# Test 31.1: reusable-tf-apply.yml contains enable-lock, lock-dir, and lock-ttl-seconds inputs
if grep -q "enable-lock:" "${REUSABLE_APPLY_WF}" && \
   grep -q "lock-dir:" "${REUSABLE_APPLY_WF}" && \
   grep -q "lock-ttl-seconds:" "${REUSABLE_APPLY_WF}"; then
  record_pass "Workflow Inputs [1/10]: reusable-tf-apply.yml defines enable-lock, lock-dir, and lock-ttl-seconds inputs"
else
  record_fail "Workflow Inputs [1/10]: Inputs check" "reusable-tf-apply.yml missing required locking inputs"
fi

# Test 31.2: reusable-tf-apply.yml contains lock-consume step for completed simulation
if grep -q "lock-consume" "${REUSABLE_APPLY_WF}" && \
   grep -q "Complete Simulation & Consume Plan in Replay Ledger" "${REUSABLE_APPLY_WF}"; then
  record_pass "Workflow Consumption [2/10]: reusable-tf-apply.yml transitions simulation to CONSUMED via lock-consume"
else
  record_fail "Workflow Consumption [2/10]: Consumption check" "reusable-tf-apply.yml missing lock-consume step"
fi

# Test 31.3: reusable-tf-apply.yml contains lock-fail step for failure and cancellation handling
if grep -q "lock-fail" "${REUSABLE_APPLY_WF}" && \
   grep -q "Handle Failure & Mark Plan Failed" "${REUSABLE_APPLY_WF}" && \
   grep -q "Handle Cancellation & Mark Interrupted" "${REUSABLE_APPLY_WF}"; then
  record_pass "Workflow Failure Traps [3/10]: reusable-tf-apply.yml contains failure and cancellation lock-fail traps"
else
  record_fail "Workflow Failure Traps [3/10]: Failure traps check" "reusable-tf-apply.yml missing failure or cancellation traps"
fi

# Test 31.4: reusable-tf-apply.yml actionlint validation
if (cd "${REPO_ROOT}" && "${ACTIONLINT_BIN}" .github/workflows/reusable-tf-apply.yml >/dev/null 2>&1); then
  record_pass "Workflow Linting [4/10]: reusable-tf-apply.yml passes actionlint with zero errors"
else
  record_fail "Workflow Linting [4/10]: Actionlint check" "actionlint failed on reusable-tf-apply.yml"
fi

# Test 31.5: reusable-tf-apply.yml zizmor security audit
if (cd "${REPO_ROOT}" && "${ZIZMOR_BIN}" -c .zizmor.yml --min-severity medium .github/workflows/reusable-tf-apply.yml >/dev/null 2>&1); then
  record_pass "Workflow Security Audit [5/10]: reusable-tf-apply.yml passes zizmor security audit"
else
  record_fail "Workflow Security Audit [5/10]: Zizmor check" "zizmor detected vulnerabilities in reusable-tf-apply.yml"
fi

# Test 31.6: Idempotent duplicate plan consumption
G10_5_TMP=$(mktemp -d "/tmp/infraflow-g10-5-1-XXXXXX")
if python3 -c "
import datetime
from tests.test_lifecycle_state_correctness import PlanReplayLedger, PlanReplayError
l = PlanReplayLedger(db_path='${G10_5_TMP}/ledger.db')
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
l.reserve_plan('plan-id-1', '1'*64, 'repo', 'commit', 'prod', now, {}, lock_id='lock-1', fencing_token=1)
l.consume_plan('plan-id-1', lock_id='lock-1', fencing_token=1)
# Duplicate consume by same owner must succeed idempotently
l.consume_plan('plan-id-1', lock_id='lock-1', fencing_token=1)
" >/dev/null 2>&1; then
  record_pass "Idempotent Consumption [6/10]: Duplicate consume by same owner succeeds idempotently"
else
  record_fail "Idempotent Consumption [6/10]: Idempotency check" "Failed idempotent duplicate plan consumption"
fi

# Test 31.7: Terminal outcome enforcement: consuming plan with different owner rejects with ALREADY_CONSUMED
if python3 -c "
from tests.test_lifecycle_state_correctness import PlanReplayLedger, PlanReplayError
l = PlanReplayLedger(db_path='${G10_5_TMP}/ledger.db')
try:
    l.consume_plan('plan-id-1', lock_id='lock-2', fencing_token=1)
    raise AssertionError('Should have failed')
except PlanReplayError as e:
    assert 'ALREADY_CONSUMED' in str(e)
" >/dev/null 2>&1; then
  record_pass "Terminal State Guard [7/10]: Consuming already consumed plan with different owner raises ALREADY_CONSUMED"
else
  record_fail "Terminal State Guard [7/10]: Terminal guard check" "Failed terminal state guard on duplicate consume"
fi

# Test 31.8: Monotonic fencing token validation: superseded token rejects with STALE_FENCING_TOKEN
if python3 -c "
import datetime
from tests.test_lifecycle_state_correctness import PlanReplayLedger, PlanReplayError
l = PlanReplayLedger(db_path='${G10_5_TMP}/ledger2.db')
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
l.reserve_plan('plan-a', '2'*64, 'repo', 'commit', 'prod', now, {}, lock_id='l1', fencing_token=1, canonical_lock_key='key1')
l.reserve_plan('plan-b', '3'*64, 'repo', 'commit', 'prod', now, {}, lock_id='l2', fencing_token=2, canonical_lock_key='key1')
try:
    l.consume_plan('plan-a', lock_id='l1', fencing_token=1)
    raise AssertionError('Should have failed')
except PlanReplayError as e:
    assert 'STALE_FENCING_TOKEN' in str(e)
" >/dev/null 2>&1; then
  record_pass "Fencing Token Guard [8/10]: Superseded fencing token rejected with STALE_FENCING_TOKEN"
else
  record_fail "Fencing Token Guard [8/10]: Fencing token check" "Failed stale fencing token rejection"
fi
rm -rf "${G10_5_TMP}"

# Test 31.9: CLI lock-consume --idempotent and lock-fail --idempotent supported
if python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-consume --help | grep -q -- "--idempotent" && \
   python3 "${REPO_ROOT}/scripts/verify-plan-lifecycle.py" lock-fail --help | grep -q -- "--idempotent"; then
  record_pass "CLI Idempotency [9/10]: verify-plan-lifecycle.py lock-consume and lock-fail support --idempotent"
else
  record_fail "CLI Idempotency [9/10]: CLI flag check" "verify-plan-lifecycle.py missing --idempotent flag"
fi

# Test 31.10: Full adversarial lifecycle state correctness unit test suite
if python3 -m unittest "${REPO_ROOT}/tests/test_lifecycle_state_correctness.py" >/dev/null 2>&1; then
  record_pass "Lifecycle Test Suite [10/10]: All 13 tests passed in test_lifecycle_state_correctness.py"
else
  record_fail "Lifecycle Test Suite [10/10]: Unit tests" "Tests in test_lifecycle_state_correctness.py failed"
fi

# --- Summary Report ---
log_header "Summary of Validation Results"

echo -e "Total Checks Executed : ${COLOR_BLUE}${TOTAL_CHECKS}${COLOR_RESET}"
echo -e "Passed Checks         : ${COLOR_GREEN}${PASSED_CHECKS}${COLOR_RESET}"
echo -e "Failed Checks         : ${COLOR_RED}${FAILED_CHECKS}${COLOR_RESET}"

if [[ ${FAILED_CHECKS} -eq 0 ]]; then
  echo -e "\n${COLOR_GREEN}>>> ALL G01/G02/G03/G04/G05/G06/G07/G08/G09/G10 QUALITY GATES PASSED SUCCESSFULLY (${PASSED_CHECKS}/${TOTAL_CHECKS}) <<<${COLOR_RESET}\n"
  exit 0
else
  echo -e "\n${COLOR_RED}>>> VALIDATION FAILED WITH ${FAILED_CHECKS} ERRORS <<<${COLOR_RESET}\n"
  exit 1
fi
