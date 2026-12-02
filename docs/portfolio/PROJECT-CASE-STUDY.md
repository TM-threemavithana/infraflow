# InfraFlow — DevOps & Platform Engineering Case Study

> **Context & Honesty Disclosure**: InfraFlow is an authored engineering portfolio project (`TM-threemavithana/infraflow`, latest published GitHub release [`v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) at `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`, while governed consumer repositories remain pinned at approved target `77484547406bee062a58ab7a6c18b07d0ed45379`). It demonstrates multi-cloud platform engineering, DevSecOps automation, and fleet governance using Terraform `mock_provider` harnesses, offline state fixtures, and ephemeral software cryptographic keys with \$0.00 cloud expenditure—not production enterprise employment deployments.

---

## 1. Project Overview

**InfraFlow** is a security-governed multi-cloud infrastructure delivery platform built around GitHub Actions reusable workflows (`workflow_call`), Open Policy Agent (`conftest`/`opa`), cryptographic plan protection, a PEP 517/621 packaged Python CLI (`infraflow`), and multi-repository fleet governance coordinating three live-governed consumer repositories (`infraflow-consumer-networking`, `infraflow-consumer-application`, `infraflow-consumer-data-platform`).

---

## 2. The Engineering Problem

Infrastructure teams managing multiple repositories across AWS, Azure, and GCP repeatedly run into five failure modes:
1. **CI/CD Sprawl & Inconsistent Guardrails**: Product teams duplicate workflow YAML files, letting scanners, formatting checks, and permission scoping diverge silently.
2. **Static Credential Exposure**: Long-lived cloud keys live in repository secrets instead of short-lived federated OIDC tokens.
3. **TOCTOU Plan Risk**: Plaintext Terraform plan artifacts reviewed on a pull request can be altered or replayed out of order before `apply`.
4. **Fragile Coordinated Upgrades**: Pushing platform updates simultaneously across independent repositories risks fleet-wide breakage without canary isolation or deterministic rollback.
5. **High CI Verification Cost**: Relying on live sandbox cloud accounts slows feedback and introduces spend/cleanup risks for open-source or portfolio iteration.

---

## 3. Goals and Non-Goals

| Goals | Explicit Non-Goals (Current Scope) |
|---|---|
| Standardize delivery via immutable SHA-pinned reusable workflows across validate, security, plan, apply, AWS, Azure, and GCP adapters | Deploying live billable infrastructure into real AWS/Azure/GCP accounts |
| Verify security gates fail-closed using adversarial regression suites (`887` Python tests, `213` OPA tests) | Replacing native cloud provider control-plane locking across multi-runner cloud fleets without cloud backends |
| Enforce hash-verified Python dependency reproducibility (`--require-hashes`, `pip-audit`, CycloneDX SBOM) | Publishing InfraFlow binaries to PyPI or requiring commercial SaaS tooling |
| Coordinate real cross-repo governance across 4 GitHub repositories with active Rulesets | Bypassing GitHub PR governance or auto-remediating live cloud drift without human review |

---

## 4. Architecture & Technology Choices

- **Four-Tier Workflow & Platform Model** (see [`../architecture/DIAGRAMS.md`](../architecture/DIAGRAMS.md)): Separates core CI (`reusable-tf-{validate,security,plan,apply}.yml`), multi-cloud adapters (`reusable-tf-{aws,azure,gcp}.yml`), fleet contract governance (`reusable-tf-governance.yml` + `config/fleet-manifest.yaml`), and Python CLI / operational maturity engines (`infraflow/` + `scripts/`).
- **Python 3.10–3.12 (`pyyaml`, `cryptography`, `sqlite3`, `fcntl`)**: Minimal runtime footprint intentionally limited to 4 direct dependencies declared in `pyproject.toml` (`PyYAML`, `cryptography`, `pycparser`, `typing-extensions`), compiling with transitive `cffi` to 5 hash-pinned runtime packages in [`requirements/runtime.txt`](../../requirements/runtime.txt) so the standalone wheel installs cleanly offline without heavy transitive trees.
- **Terraform >= 1.6.0 & `mock_provider` + `.tftest.hcl`**: Native offline validation and module testing across five reference suites under [`examples/`](../../examples/) at \$0.00 spend.
- **OPA / Conftest + TFLint + Trivy + Actionlint + Zizmor + Gitleaks**: Defense-in-depth static analysis covering Terraform HCL, generated plan JSON, workflow supply chain pinning, and secret history.

---

## 5. Major Implementation Milestones

- **G01–G06 (Core Delivery & Plan Protection)**: Reusable validate, security, speculative plan, protected apply, canonical plan provenance (`verify-plan-integrity.py` Ed25519 + in-toto DSSE), AES-256-GCM envelope encryption (`kms-envelope.py`), semantic destruction blast-radius checks (`assess-destruction.py`), and ACID SQLite replay ledger (`verify-plan-lifecycle.py`).
- **G07 (Multi-Cloud Adapters)**: AWS (IAM OIDC, S3/DynamoDB), Azure (Entra ID WIF, Blob/leases), and GCP (WIF, GCS/preconditions) workflows, Rego suites, and negative adversarial suites (`$0.00` cloud-free).
- **G08 (Multi-Repo Adoption & Fleet Upgrades)**: Consumer contract validator (`validate-consumer.py`), central registry (`config/fleet-manifest.yaml`), out-of-band ruleset auditor (`audit-consumer-fleet.py`), transactional Canary-before-Progressive upgrade planner (`plan-fleet-upgrade.py`), and `rollback_sha` reversion.
- **G09 (Operational Maturity)**: Schema v1.0 telemetry with credential scrubbing (`emit-telemetry.py`), 5-pillar compliance dashboard (`generate-compliance-dashboard.py`), 6-category state drift simulator (`simulate-drift.py`), signed upgrade campaigns (`orchestrate-campaign.py`), and unified verifier (`verify-operational-maturity.py`).
- **G10 (Unified CLI, Onboarding, Secret Defense, LocalFS Locking)**: `infraflow` Python package + CLI (`doctor`, `init`, `validate`, `drift`, `upgrade`, `register`, `lock`), single-host POSIX `fcntl.flock` + monotonic high-water-mark fencing tokens (`LocalFSDriver`), and standalone PEP 517 wheel/sdist packaging (`v0.8.0`).
- **v0.9.0 Hardening & Modularization Phases**:
  - Multi-version CI reliability (`3.10`–`3.12`), zero-skip precision test accounting, and standalone packaging parity.
  - Hash-verified lockfile automation (`lock-dependencies.sh --check`), `pip-audit --strict`, and CycloneDX SBOM artifact generation.
  - Progressive consumer fleet upgrade (`2ce0ddd5...` -> `77484547...`) plus verified rollback compatibility to `be51718f...` across all 3 consumer repositories.
  - `coverage.py` branch+statement instrumentation (`>= 75.00%` combined gate) with report consistency cross-checks preventing tampered percentages.
  - Phase 7 architectural decomposition of a ~2,019-line `infraflow/cli.py` monolith into a strict 7-module DAG while removing hardcoded machine paths and privileged CI `sudo` fixture copies, culminating in fail-closed uniform fleet completeness across audit, planning, campaign, dashboard, and operational maturity checks.

---

## 6. Difficult Engineering Challenges & Defects Discovered and Corrected

1. **Eliminating Privileged CI Fixture Coupling & Hardcoded Paths**: Earlier CI relied on `sudo mkdir` fixture paths under a developer home directory to fake consumer sibling folders and hardcoded Conftest paths inside test harnesses. Phase 7 replaced this with portable path discovery (`INFRAFLOW_PLATFORM_DIR`, `INFRAFLOW_FLEET_ROOT`, `INFRAFLOW_CONFTEST_BIN`, `shutil.which`) and `fixtures/consumers/` fallbacks strictly guarded to auto-discovery mode.
2. **Preventing Silent Mixed Fleet Layouts & Fallback Masking**: Per-consumer path fallback could mix 2 local repository checkouts with 1 bundled test fixture, hiding missing repositories. Fixed via uniform layout selection (`_select_uniform_layout`) and treating `Path(".")` / `INFRAFLOW_FLEET_ROOT` as strictly authoritative without fixture substitution.
3. **Closing Permissive `enforce_threshold=0.0` Compliance Bypass**: Explicit incomplete fleets previously produced `NON_COMPLIANT` / `0.0%` scores yet exited `0` when the dashboard threshold defaulted to `0.0` (and passed Pillar 2 in `verify-operational-maturity.py` when `enforce_threshold=0.0` or lower than partial score). Both entrypoints now separate informational score threshold checking from mandatory fleet completeness—failing closed (`exit 1`) whenever registered consumers are missing while preserving informational `0.0`-threshold posture runs on complete fleets.
4. **Hardening Coverage Gate Accounting Against Inconsistent Reports**: Updated `evaluate_coverage_gate()` in [`scripts/run-python-tests.py`](../../scripts/run-python-tests.py) to reconcile `totals.percent_covered` directly against underlying statement and branch counts instead of blindly trusting summary percentages, backed by adversarial negative tests (`tests/test_coverage_gate_negative.py`).
5. **Fixing Substring Decommission Bypass in Semantic Destruction Policies**: Heuristic resource-name substring matches (`"decommission"`) could bypass critical resource deletion blocks; replaced with explicit schema-validated `infraflow_authorization` payloads bound to plan digests.

---

## 7. Measured Verification Results (Baseline `main` @ `e1df963a`)

- **Python Unit & Adversarial Suite**: **887 / 887 tests passing (`0` skips, `0` errors)** across Python `3.10`, `3.11`, and `3.12`.
- **Combined Code Coverage (Python 3.12 CI)**: **`76.60%`** combined (`79.97%` statement, `68.41%` branch across `9,411` statements and `3,872` branches; gate `>= 75.00%`).
- **Policy-as-Code Suite**: **213 / 213 OPA & Conftest tests passing**.
- **Standalone Packaging**: **47 packaging tests passing** across isolated Python `3.10`, `3.11`, and `3.12` wheel/sdist virtual environments.
- **Supply Chain & Static Security**: `./scripts/lock-dependencies.sh --check` clean; 4 lockfiles pass `pip-audit --strict`; CycloneDX SBOM emitted; `actionlint`, `zizmor`, and `gitleaks` clean.
- **Consumer Fleet Posture**: All 3 external consumer repositories active under GitHub Rulesets at `77484547406bee062a58ab7a6c18b07d0ed45379`; CI fleet gate reports `100.0%` compliance and `COMPLIANT_AND_VERIFIED` operational maturity.

---

## 8. Technical Trade-Offs & Limitations

- **Decomposing CLI vs. Preserving Cohesive Security Engines**: `infraflow/cli.py` was cleanly split into 7 acyclic modules plus backward-compatible `__all__` facade exports, whereas [`infraflow/locking.py`](../../infraflow/locking.py) (~1,649 lines) and standalone scripts (`validate-terraform-safety.py`, `verify-plan-integrity.py`, `verify-plan-lifecycle.py`) were intentionally preserved as single files so cryptographic boundaries, pickleable concurrency types, and no-`PYTHONPATH` script portability stay audit-simple.
- **Single-Host LocalFS Locking & Ephemeral SQLite**: `LocalFSDriver` (`fcntl.flock`) and `.infraflow/plan_replay_ledger.db` provide verifiable concurrency and replay mechanics on one host without cloud spending, but do not coordinate across independent hosted CI runner VMs until cloud backends (`DynamoDB`, `Azure Blob Lease`, `GCS`) are implemented.
- **Simulated Cloud Execution**: OIDC federation, remote state backends, and drift diffs are verified offline without AWS/Azure/GCP accounts.
- **Solo-Maintainer Branch Ruleset**: GitHub Ruleset `28389602` prevents direct pushes, force pushes, deletions, and failed status checks (`bypass_actors: []`), with `required_approving_review_count: 0` configured for single-maintainer operation.

---

## 9. Future Improvements

1. Implement real cloud-backed distributed lock drivers (`DynamoDB`, `Azure Blob`, `GCS`) behind the existing `DistributedLockDriver` abstraction.
2. Externalize the plan replay ledger backend for durable cross-runner state tracking.
3. Add live cloud sandbox smoke validation jobs under dedicated manual/scheduled environments with strict cloud OIDC budgets.

---

## 10. What InfraFlow Demonstrates About Platform & DevOps Engineering

Rather than stopping at basic YAML automation, InfraFlow applies systems-engineering rigor to infrastructure delivery: **immutable supply chain boundaries, defense-in-depth cryptography, adversarial negative testing, fail-closed CI quality gates, cross-repository rollout safety, and clean API modularization**.
