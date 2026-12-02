# Phase 7: Architecture Modularization and Environment Portability

**Status**: Implemented (InfraFlow v0.9.0 Phase 7)  
**Scope**: `infraflow` CLI package decomposition, environment-independent fleet & policy discovery, CI portability hardening, and large-module architectural boundaries.

---

## 1. CLI Modularization & Dependency Boundaries

Previously, `infraflow/cli.py` (~2,019 lines) combined argument parsing, path discovery, credential redaction, terminal ANSI styling, Conftest policy error enrichment, 12-dimension diagnostics, and all seven subcommand handlers in a single file.

In Phase 7, those responsibilities were extracted into cohesive single-purpose modules inside `infraflow/` arranged as a strict Directed Acyclic Graph (DAG):

| Module | Primary Responsibility | Public Exports | Allowed Internal Dependencies |
|---|---|---|---|
| `infraflow/constants.py` | Version, canonical repo reference, exit codes | `PLATFORM_VERSION`, `PLATFORM_CANONICAL_REF`, `EXIT_OK`, `EXIT_ERROR`, `EXIT_SECURITY` | None |
| `infraflow/sanitization.py` | Regex credential scrubbing & fail-closed path checks | `SecretSanitizer`, `PathValidator`, `SecurityValidationError`, `RE_*` | None |
| `infraflow/terminal.py` | `NO_COLOR`/TTY-aware ANSI styling | `Color` | None |
| `infraflow/policy_enhancer.py` | Conftest JSON/text parsing & remediation enrichment | `PolicyViolation`, `PolicyErrorEnhancer` | None |
| `infraflow/environment.py` | Portable root/scripts/policies/binary/fleet discovery | `get_repo_root`, `get_scripts_dir`, `get_policies_dir`, `resolve_platform_dir`, `resolve_fleet_root`, `find_binary`, `get_environment_with_local_bin`, `load_script_module`, `resolve_facade_attr` | `resources` |
| `infraflow/doctor.py` | 12-dimension readiness & binary diagnostics | `DiagnosticCheck`, `PlatformDoctor` | `environment`, `resources` |
| `infraflow/commands.py` | Subcommand execution handlers (`doctor`, `validate`, `drift`, `upgrade`, `init`, `register`, `lock`) | `CLIHandlers` | Leaf modules + `doctor`, `locking`, `registrar`, `scaffold`, `resources` |
| `infraflow/cli.py` | Canonical public API facade, `build_parser()`, and `main()` | Re-exports all legacy symbols + `build_parser`, `main`, `__all__` | All CLI submodules |

### Compatibility & Mock Resolution Contract

- Existing callers importing `from infraflow.cli import ...` and `scripts/infraflow-cli.py` receive exact symbol identity preserved via `infraflow/cli.py`.
- Dynamic monkeypatches such as `mock.patch.object(infraflow.cli, "find_binary", ...)` and `mock.patch.object(infraflow.cli.PlatformDoctor, "run_all_checks", ...)` remain honored through `resolve_facade_attr(...)` without introducing import-time circular dependencies.
- Structural DAG invariants and import-order independence are enforced by `tests/test_modularization_and_portability.py`.

---

## 2. Large-Module Architecture Assessment & Deferred Debt

An explicit architectural review of the other large modules (>1,100 lines) concluded that decomposing security-critical engines solely to hit arbitrary file-size targets would increase indirection and audit surface without commensurate maintainability gain:

- **`infraflow/locking.py` (~1,649 lines)**: Implements a cohesive single domain (canonical lock keys, payload integrity hashing, `LocalFSDriver` POSIX `flock` atomic storage, `MockDistributedDriver`, and `LockManager` heartbeat renewal). Multiple `multiprocessing` concurrency suites pickle lock records and exceptions directly from `infraflow.locking`. Preserved as a single module; deferred split into `locking/` subpackages until a real cloud driver (e.g., DynamoDB or GCS lock backend) is introduced.
- **`scripts/validate-terraform-safety.py` (~1,726 lines)**: Standalone HCL tokenizer, recursive-descent block parser, `.tftest.hcl` validator, and cloud-free backend checks executed without requiring `infraflow` on `PYTHONPATH`. Preserved intact to retain standalone executability and auditability.
- **`scripts/verify-plan-integrity.py` (~1,142 lines)** & **`scripts/verify-plan-lifecycle.py` (~1,679 lines)**: Standalone Ed25519 provenance/attestation signing engine and SQLite replay-ledger / authorization state machine. Preserved intact so cryptographic boundaries remain inspectable in one place per engine.
- **`scripts/orchestrate-campaign.py` (~1,161 lines)**: Campaign state machine & canary gate orchestrator. Environment-coupled consumer path resolution was refactored cleanly in Phase 7 without perturbing campaign signature or rollback logic.

---

## 3. Environment Portability & CI Hardening

Machine-specific local path assumptions (`"/home/tharuka/projects"` and `"/home/tharuka/.local/bin/conftest"`) and the privileged CI workaround were eliminated:

- **CI Workflow (`.github/workflows/ci.yml`)**: Removed the `Setup Local Test Fixture Paths` step that ran `sudo mkdir -p /home/tharuka/projects`, `sudo cp`, and `sudo chown`. Updated `Verify Wheel Archive Contents` to validate all newly extracted `infraflow/*.py` modules.
- **Fleet & Validation Scripts**:
  - `scripts/audit-consumer-fleet.py`, `scripts/plan-fleet-upgrade.py`, `scripts/orchestrate-campaign.py`, and `scripts/generate-compliance-dashboard.py` now resolve platform and fleet defaults dynamically from `INFRAFLOW_PLATFORM_DIR`, `INFRAFLOW_REPO_ROOT`, `INFRAFLOW_FLEET_ROOT`, relative checkout siblings (when present), and repository `fixtures/consumers/`. Explicit missing `--fleet-root` directories continue to fail closed.
  - `scripts/run_azure_negative_tests.py` resolves `PLATFORM_DIR` via `INFRAFLOW_PLATFORM_DIR`/`INFRAFLOW_REPO_ROOT`, `.infraflow-platform`, current repository root, or sibling `../infraflow`, and locates `conftest` via `INFRAFLOW_CONFTEST_BIN`, `RUNNER_TEMP`, `shutil.which("conftest")`, `Path.home() / ".local/bin/conftest"`, and system paths.
- **Test Harness (`tests/test_azure_adapter.py`, `tests/test_azure_adversarial_integration.py`, `tests/test_gcp_adversarial_integration.py`, `tests/test_critical_resources.py`)**: Replaced hardcoded `/home/tharuka` paths with portable `INFRAFLOW_CONFTEST_BIN`, `RUNNER_TEMP`, `shutil.which`, `Path.home()`, and standard system paths.

---

## 4. Fleet Discovery Consistency & Fail-Closed Compliance Integration

Phase 7 follow-on hardening eliminated layout ambiguity and permissive exit defaults across all fleet tools:

- **Uniform Layout Selection (`infraflow/environment.py: resolve_fleet_selection`)**: Fleet roots select a single consistent directory convention (`repository`, `consumer_id`, or `workload`) across all registered consumers in `config/fleet-manifest.yaml` rather than mixing sibling clones with repository fixtures on a per-consumer basis. Nested `fixtures/consumers/<workload>` fallback is rejected under explicit `--fleet-root` or `INFRAFLOW_FLEET_ROOT` overrides.
- **Authoritative `Path(".")` vs `None`**: Passing `Path(".")` (`--fleet-root .`) resolves the current directory authoritatively instead of silently converting `"."` to auto-discovery (`None`). Only an omitted/`None` root performs automatic sibling -> fixture fallback.
- **Fail-Closed Completeness Across Dashboard & Operational Maturity Gates**:
  - `scripts/generate-compliance-dashboard.py: generate_compliance_report()` returns `fleet_is_complete`, `missing_consumers`, `fleet_layout`, and `fleet_selection_source` inside `fleet_summary` without turning the reporting function into an exception-only API.
  - Both `generate-compliance-dashboard.py` CLI (`main()`) and `scripts/verify-operational-maturity.py` (`verify_compliance_pillar()`) fail closed (exit code `1` / Pillar 2 `FAIL` -> `overall_status = "NON_COMPLIANT"`) whenever consumers are missing or `fleet_is_complete` is `False`, independently of `enforce_threshold` (including `0.0`).
  - Complete uniform fleets continue to honor `--enforce-threshold` (`0.0` allows informational posture reporting on the dashboard without threshold failure; `> 0.0` enforces the score floor).

---

## 5. Dependency Reproducibility & Standalone Packaging Integration

- **Hash-Verified Requirement Lockfiles**: [`requirements/runtime.txt`](../../requirements/runtime.txt), [`requirements/dev.txt`](../../requirements/dev.txt), [`requirements/build.txt`](../../requirements/build.txt), and [`requirements/lock.txt`](../../requirements/lock.txt) are compiled with `pip-compile --generate-hashes`, verified via [`scripts/lock-dependencies.sh --check`](../../scripts/lock-dependencies.sh), and audited with `pip-audit --strict` across all CI Python versions (`3.10`, `3.11`, `3.12`).
- **PEP 517/621 Packaging Parity**: `pyproject.toml` packages `infraflow/` and `infraflow.resources` (`scripts/`, `policies/`, `templates/`, `config/fleet-manifest.yaml`, `build_metadata.json`). Isolated wheel and sdist verification (`tests/test_standalone_packaging.py`) proves all 7 CLI subcommands execute cleanly outside the source tree using runtime dependencies alone.
