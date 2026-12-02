# Changelog

All notable changes to **InfraFlow** are documented in this file.

This project adheres to [Semantic Versioning 2.0.0](https://semver.org/) for platform releases and requires immutable 40-character commit SHA pinning for consumer reusable workflow integrations.

---

## [0.9.0] — Published (`2026-12-02`)

- **GitHub Release**: [`v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) (`2026-12-02T06:46:53Z`)
- **Released Source Commit**: `98ba3a430ee1d198ccf5c59872e82afe533fa0cf` (verified by [`InfraFlow CI #46825457314`](https://github.com/TM-threemavithana/infraflow/actions/runs/46825457314) and [`Fleet Observability #46825481668`](https://github.com/TM-threemavithana/infraflow/actions/runs/46825481668))
- **Detailed Notes**: [`docs/release-notes-v0.9.0.md`](docs/release-notes-v0.9.0.md)

### Added
- Fail-closed CI quality gates across Python `3.10`, `3.11`, and `3.12` (`scripts/run-python-tests.py` with zero-skip accounting and `coverage.py` combined statement+branch `>= 75.00%` gate + tampered/inconsistent coverage summary rejection).
- AST-based Terraform safety validator (`scripts/validate-terraform-safety.py`) closing comment/heredoc, provider alias, `data "external"`, and external-directory classification bypasses.
- Standalone Python PEP 517 wheel/sdist distribution resource loader (`infraflow/resources/__init__.py`) and isolated wheel/sdist outside-repo packaging verification (`tests/test_standalone_packaging.py`).
- Hash-verified Python lockfiles (`requirements/{runtime,dev,build,lock}.txt`), `./scripts/lock-dependencies.sh --check`, `.terraform.lock.hcl` provider locks across reference modules, `.github/dependabot.yml`, `pip-audit --strict`, and CycloneDX runtime dependency SBOM artifact generation.
- Modularized Phase 7 Python architecture under `infraflow/` (`constants.py`, `terminal.py`, `sanitization.py`, `environment.py`, `doctor.py`, `policy_enhancer.py`, `commands.py`) with acyclic DAG enforcement and backward-compatible `infraflow.cli` facade exports.
- Portfolio, architecture, and onboarding documentation (`docs/architecture/DIAGRAMS.md`, `docs/portfolio/PROJECT-CASE-STUDY.md`, `docs/portfolio/DEMO-WALKTHROUGH.md`, `docs/portfolio/INTERVIEW-GUIDE.md`, `docs/portfolio/PORTFOLIO-SUMMARY.md`).

### Changed
- Reconciled progressive consumer fleet upgrade from `2ce0ddd5...` to `77484547...` across `infraflow-consumer-networking`, `infraflow-consumer-application`, and `infraflow-consumer-data-platform` while retaining verified rollback compatibility (`be51718f...`).
- Synchronized package metadata, runtime constants, and CLI reporting to `0.9.0` on tagged commit `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`; post-publication metadata reconciliation updates only `current_release_tag` and `current_release_sha` on `main` (preserving immutable `v0.9.0` build artifacts, approved consumer deployment target `77484547406bee062a58ab7a6c18b07d0ed45379`, existing consumer pins, and known-good rollback `be51718f06a2662099500a710e93e6e8201b4f1c` until separate staged rollout authorization).

### Fixed
- Eliminated privileged `sudo` fixture setups and hardcoded machine/binary paths (`INFRAFLOW_PLATFORM_DIR`, `INFRAFLOW_FLEET_ROOT`, `INFRAFLOW_CONFTEST_BIN`, `shutil.which`).
- Enforced fail-closed uniform fleet layout discovery (preventing mixing local clones with bundled test fixtures) and blocked `enforce_threshold=0.0` bypasses in `scripts/generate-compliance-dashboard.py` and `scripts/verify-operational-maturity.py` when fleets are incomplete.
- Preserved raw binary Key Encryption Key (KEK) handling across `scripts/kms-envelope.py`.

---

## [0.8.0] — Published (`2026-11-23`)

**GitHub Release**: [`v0.8.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.8.0)  
**Detailed Notes**: [`docs/release-notes-v0.8.0.md`](docs/release-notes-v0.8.0.md)

### Added
- Unified `infraflow` Python CLI (`doctor`, `validate`, `drift`, `upgrade`, `init`, `register`, `lock`) and PEP 517/621 `pyproject.toml` packaging.
- Transactional consumer scaffolding (`infraflow init`) and atomic fleet manifest registration (`infraflow register`).
- Pre-plan consumer secret scanner (`scripts/scan-secrets.py`) and schema-validated semantic destruction authorization payloads (`infraflow-destruction-confirmation-v1`).
- Single-host distributed state locking (`LocalFSDriver` POSIX `fcntl.flock` + durable monotonic high-water-mark fencing) and SQLite plan replay ledger integration (`scripts/verify-plan-lifecycle.py`).

---

## [0.7.0] — Published

**GitHub Release**: [`v0.7.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.7.0)  
**Detailed Notes**: [`docs/release-notes-v0.7.0.md`](docs/release-notes-v0.7.0.md)

### Added
- Schema v1.0 JSON-Lines telemetry stream (`scripts/emit-telemetry.py`) with recursive secret scrubbing and SHA-256 canonical event digests.
- Offline 5-pillar compliance scoring dashboard (`scripts/generate-compliance-dashboard.py`), 6-category state drift simulator (`scripts/simulate-drift.py`), signed upgrade campaigns (`scripts/orchestrate-campaign.py`), and unified operational maturity verification (`scripts/verify-operational-maturity.py`).

---

## [0.1.0] – [0.6.0] — Historical Foundation Releases

**Milestones**: `G01`–`G08` (`v0.1.0` core reusable workflows, `v0.2.0` DevSecOps policy/scanning, `v0.3.0` security hardening, `v0.4.0` multi-cloud governance, `v0.5.0` plan attestation/signing, `v0.6.0` KMS envelope encryption & multi-repo fleet foundation). See [`docs/architecture/MILESTONES.md`](docs/architecture/MILESTONES.md) and [GitHub Releases](https://github.com/TM-threemavithana/infraflow/releases).
