#!/usr/bin/env bash
# ==============================================================================
# InfraFlow - Deterministic Dependency Lockfile Maintenance Script
# ==============================================================================
# Regenerates and verifies cryptographic hash-pinned requirements for:
#   - Runtime: requirements/runtime.txt (from pyproject.toml)
#   - Dev/Test: requirements/dev.txt (from requirements/dev.in)
#   - Build: requirements/build.txt (from requirements/build.in)
#   - Lock Tooling: requirements/lock.txt (from requirements/lock.in)
# ==============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

PIP_COMPILE=""
if [ -n "${INFRAFLOW_PIP_COMPILE:-}" ]; then
    if [ ! -x "${INFRAFLOW_PIP_COMPILE}" ]; then
        echo "ERROR: INFRAFLOW_PIP_COMPILE='${INFRAFLOW_PIP_COMPILE}' is not executable." >&2
        exit 1
    fi
    PIP_COMPILE="${INFRAFLOW_PIP_COMPILE}"
elif [ -n "${INFRAFLOW_TOOLS_VENV:-}" ]; then
    if [ ! -x "${INFRAFLOW_TOOLS_VENV}/bin/pip-compile" ]; then
        echo "ERROR: INFRAFLOW_TOOLS_VENV='${INFRAFLOW_TOOLS_VENV}' does not contain an executable bin/pip-compile." >&2
        exit 1
    fi
    PIP_COMPILE="${INFRAFLOW_TOOLS_VENV}/bin/pip-compile"
elif [ -n "${VIRTUAL_ENV:-}" ] && [ -x "${VIRTUAL_ENV}/bin/pip-compile" ]; then
    PIP_COMPILE="${VIRTUAL_ENV}/bin/pip-compile"
elif command -v pip-compile >/dev/null 2>&1; then
    PIP_COMPILE="$(command -v pip-compile)"
elif [ -x "${REPO_ROOT}/.venv/bin/pip-compile" ]; then
    PIP_COMPILE="${REPO_ROOT}/.venv/bin/pip-compile"
elif [ -x "${REPO_ROOT}/venv/bin/pip-compile" ]; then
    PIP_COMPILE="${REPO_ROOT}/venv/bin/pip-compile"
else
    echo "ERROR: pip-compile not found. Activate a virtualenv with requirements/lock.txt installed, add it to PATH, or set INFRAFLOW_TOOLS_VENV / INFRAFLOW_PIP_COMPILE." >&2
    exit 1
fi

if ! "${PIP_COMPILE}" --version >/dev/null 2>&1; then
    echo "ERROR: Selected pip-compile at '${PIP_COMPILE}' failed to execute cleanly (check its Python interpreter and dependencies)." >&2
    exit 1
fi

echo "==> Using pip-compile: $("${PIP_COMPILE}" --version)"

CHECK_ONLY=false
if [ "${1:-}" = "--check" ]; then
    CHECK_ONLY=true
    echo "==> Running in CHECK mode: verifying lockfile freshness..."
fi

mkdir -p requirements

if [ "${CHECK_ONLY}" = true ]; then
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_DIR}"' EXIT

    echo "==> Checking runtime.txt against pyproject.toml..."
    "${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras pyproject.toml -o "${TMP_DIR}/runtime.txt" >/dev/null 2>&1
    if ! diff -u -I '^#.*' requirements/runtime.txt "${TMP_DIR}/runtime.txt" >/dev/null 2>&1; then
        echo "ERROR: requirements/runtime.txt is out of date with pyproject.toml. Run ./scripts/lock-dependencies.sh." >&2
        exit 1
    fi

    echo "==> Checking dev.txt against requirements/dev.in..."
    "${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras requirements/dev.in -o "${TMP_DIR}/dev.txt" >/dev/null 2>&1
    if ! diff -u -I '^#.*' requirements/dev.txt "${TMP_DIR}/dev.txt" >/dev/null 2>&1; then
        echo "ERROR: requirements/dev.txt is out of date with requirements/dev.in. Run ./scripts/lock-dependencies.sh." >&2
        exit 1
    fi

    echo "==> Checking build.txt against requirements/build.in..."
    "${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras requirements/build.in -o "${TMP_DIR}/build.txt" >/dev/null 2>&1
    if ! diff -u -I '^#.*' requirements/build.txt "${TMP_DIR}/build.txt" >/dev/null 2>&1; then
        echo "ERROR: requirements/build.txt is out of date with requirements/build.in. Run ./scripts/lock-dependencies.sh." >&2
        exit 1
    fi

    echo "==> Checking lock.txt against requirements/lock.in..."
    "${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras requirements/lock.in -o "${TMP_DIR}/lock.txt" >/dev/null 2>&1
    if ! diff -u -I '^#.*' requirements/lock.txt "${TMP_DIR}/lock.txt" >/dev/null 2>&1; then
        echo "ERROR: requirements/lock.txt is out of date with requirements/lock.in. Run ./scripts/lock-dependencies.sh." >&2
        exit 1
    fi

    echo "==> All lockfiles are verified fresh and synchronized with inputs."
    exit 0
fi

echo "==> Generating requirements/runtime.txt from pyproject.toml..."
"${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras pyproject.toml -o requirements/runtime.txt

echo "==> Generating requirements/dev.txt from requirements/dev.in..."
"${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras requirements/dev.in -o requirements/dev.txt

echo "==> Generating requirements/build.txt from requirements/build.in..."
"${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras requirements/build.in -o requirements/build.txt

echo "==> Generating requirements/lock.txt from requirements/lock.in..."
"${PIP_COMPILE}" --generate-hashes --allow-unsafe --strip-extras requirements/lock.in -o requirements/lock.txt

echo "==> Validating generated lockfiles..."
for lock in requirements/runtime.txt requirements/dev.txt requirements/build.txt requirements/lock.txt; do
    if [ ! -s "${lock}" ]; then
        echo "ERROR: Generated lockfile ${lock} is missing or empty!" >&2
        exit 1
    fi
    if ! grep -q -- '--hash=sha256:' "${lock}"; then
        echo "ERROR: Generated lockfile ${lock} does not contain SHA-256 hashes!" >&2
        exit 1
    fi
    echo "    - ${lock}: $(grep -c -- '--hash=sha256:' "${lock}") hashes, $(grep -c '^[a-zA-Z0-9_-]\+==' "${lock}") packages"
done

echo "==> Dependency locking complete and verified."
