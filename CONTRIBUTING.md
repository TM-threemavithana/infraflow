# Contributing to InfraFlow

Thank you for contributing to **InfraFlow**! Every contribution—code, policy rule, workflow update, or documentation improvement—must preserve InfraFlow's core security and cloud-free guarantees.

---

## 1. Core Engineering & Safety Invariants

1. **Zero Cloud Spending (\$0.00)**: All tests, adapters, and verification suites must execute locally and in GitHub Actions without live cloud credentials or billable resources.
2. **Read-Only Automated Governance**: Compliance scoring, drift simulation, and fleet auditing report posture without performing destructive automated cloud remediation.
3. **Immutable SHA Pinning**: External GitHub Actions and consumer reusable workflow references must pin 40-character commit SHAs. Mutable tags (`@v1`, `@main`) are rejected.
4. **Least-Privilege Permissions & Fail-Closed Paths**: Workflows default to `contents: read`; Python tooling rejects symlinks and path traversals and never runs subprocesses with `shell=True`.
5. **Reproducible Dependencies**: Runtime, dev, build, and lock-tool dependencies are hash-pinned under [`requirements/`](requirements/) via `pip-compile --generate-hashes`.

---

## 2. Local Development & Toolchain Setup

### Required Python Environment
- **Python**: `3.10`, `3.11`, or `3.12`
- **Core Runtime Dependencies**: 4 direct dependencies declared in [`pyproject.toml`](pyproject.toml) (`PyYAML`, `cryptography`, `pycparser`, `typing-extensions`), resolved with transitive `cffi` into **5 total hash-locked packages** in [`requirements/runtime.txt`](requirements/runtime.txt)
- **Dev/Build/Audit Tooling**: Locked in [`requirements/dev.txt`](requirements/dev.txt), [`requirements/build.txt`](requirements/build.txt), and [`requirements/lock.txt`](requirements/lock.txt)

```bash
# Linux / macOS / WSL2
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --require-hashes -r requirements/dev.txt -r requirements/build.txt -r requirements/lock.txt
python3 -m pip install --no-deps --no-build-isolation -e .

# Minimal runtime-only editable install:
# python3 -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt
# python3 -m pip install --no-deps --no-build-isolation -e .
```
On Windows PowerShell, activate via `.\.venv\Scripts\Activate.ps1` and run the same `python -m pip install ...` commands (or `python -m pip install -e .` as an unpinned alternative).

### Required / Recommended External Binaries
Check availability cleanly with `infraflow doctor`:
- `terraform` (`>= 1.6.0`, `1.10.4` recommended) and `git` (`>= 2.0`)
- Policy & static security tools: `conftest`, `opa`, `tflint`, `trivy`
- CI & secret audit tools: `actionlint`, `zizmor`, `gitleaks`, `shellcheck`

---

## 3. Local Verification Suite

Before opening a Pull Request, run the relevant verification gates:

```bash
# 1. Full Python regression suite + fail-closed zero-skip accounting + >= 75.0% combined coverage
python3 scripts/run-python-tests.py --tests-dir tests --reports-dir reports --coverage --min-coverage 75.0

# 2. OPA / Rego enterprise policy tests (213 tests)
opa test policies/
conftest verify --policy policies/

# 3. Standalone packaging verification (wheel & sdist)
python3 -m unittest -v tests/test_standalone_packaging.py

# 4. Lockfile freshness & dependency CVE audit
./scripts/lock-dependencies.sh --check
pip-audit -r requirements/runtime.txt --strict --disable-pip

# 5. Workflow linting, security audit, and secret scan
actionlint
zizmor -c .zizmor.yml --min-severity medium .github/workflows
gitleaks detect --source . --verbose
```

---

## 4. Submitting a Pull Request

1. **Branching**: Create a focused feature branch from `main` (never commit directly to `main`, which is protected by Ruleset `28389602`).
2. **Conventional Commits**: Use clear prefixes (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`).
3. **Documentation & Accuracy**: Keep [`README.md`](README.md) metrics, CLI guides under [`docs/usage/`](docs/usage/), and relative Markdown links synchronized with actual behavior. Verify `git diff --check` is clean.
4. **Evidence Preservation**: Avoid altering historical timestamped audit reports under `docs/evidence/` except when repairing broken local path references.

---

## 5. Security Vulnerabilities

Do **not** open a public GitHub issue for suspected security vulnerabilities or credential exposures. Contact repository maintainers privately or submit a private GitHub Security Advisory.
