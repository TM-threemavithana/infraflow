# InfraFlow v0.9.0 — Quality Gates, Supply Chain Hardening & Modular Architecture (Cloud-Free)

- **Status:** **Published** — [GitHub Release `v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) (`2026-12-02T06:46:53Z`) on released `main` commit `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`.
- **Main CI & Fleet Evidence:** [`InfraFlow CI #46825457314`](https://github.com/TM-threemavithana/infraflow/actions/runs/46825457314) (`18 / 18` jobs passed; `887` Python tests, `76.60%` combined coverage) · [`Fleet Observability #46825481668`](https://github.com/TM-threemavithana/infraflow/actions/runs/46825481668) (`100.0%` compliance against `95.0%` gate, zero drift).
- **Approved Consumer Deployment Target:** `77484547406bee062a58ab7a6c18b07d0ed45379` (known-good rollback `be51718f06a2662099500a710e93e6e8201b4f1c`, `fleet-verified` across all 3 consumer repositories; unchanged by platform release publication).
- **Previous Release:** [`v0.8.0`](release-notes-v0.8.0.md) (`16ed6f6b0880333190c1e861452060b7414a240d`)

> [!CAUTION]
> **CLOUD-FREE GOVERNANCE & REAL GITHUB BOUNDARY DISCLOSURE**:
> - **Zero Cloud Credentials & $0.00 Cloud Spend**: All multi-cloud adapters (AWS, Azure, GCP), Terraform reference suites, state locking (`LocalFSDriver`), drift simulation, and plan encryption/signature suites run 100% locally and in CI using `mock_provider` harnesses, offline fixtures, and ephemeral software cryptographic keys. No live AWS, Azure, or GCP accounts are provisioned or touched.
> - **Real GitHub Infrastructure**: InfraFlow coordinates four real GitHub repositories under active GitHub Rulesets (`TM-threemavithana/infraflow`, `infraflow-consumer-networking`, `infraflow-consumer-application`, `infraflow-consumer-data-platform`), executing real GitHub Actions workflows (`InfraFlow Required Quality Gate`, `Fleet Observability & Compliance Gate`).

---

## What Changed Since v0.8.0

InfraFlow **v0.9.0** consolidates seven progressive engineering phases (`165e03fd` through `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`) spanning CI fail-closed enforcement, standalone packaging, reproducible supply-chain security, consumer fleet upgrades, coverage instrumentation, architectural modularization, portfolio documentation, and verified distribution publication.

### 1. Comprehensive Automated Quality & Security Gates (`#9`, `165e03fd`)
- Replaced legacy grep/regex Terraform safety checks with an AST/tokenizing validator (`scripts/validate-terraform-safety.py`) that closes comment, heredoc, provider alias, `data "external"`, provisioner, and arbitrary external-directory classification bypasses.
- Added zero-skip fail-closed Python test orchestration (`scripts/run-python-tests.py`) and aligned GitHub Actions CI (`InfraFlow Required Quality Gate` and `Fleet Observability & Compliance Gate`) across Terraform, OPA, Conftest, Actionlint, Zizmor, and Gitleaks.

### 2. Standalone CLI Packaging & Distribution Parity (`#10`, `a2dc8ecc`)
- Packaged `infraflow` as a self-contained PEP 517/621 wheel and source distribution (`pyproject.toml`, `setup.py`, `MANIFEST.in`) embedding approved automation scripts, Rego policies, fleet manifest defaults, templates, and verified `build_metadata.json` via `infraflow/resources/__init__.py`.
- Enforced strict script/resource subpath validation (rejecting symlinks, null bytes, and path traversal) and isolated outside-repo wheel/sdist execution tests (`tests/test_standalone_packaging.py`) across Python `3.10`, `3.11`, and `3.12`.
- Added `0.9.0` version synchronization across `pyproject.toml`, `infraflow/constants.py`, `infraflow/__init__.py`, `infraflow/resources/__init__.py`, `setup.py`, CLI outputs, and cache-identity keys (`get_resource_cache_identity()`), backed by regression test `test_47_release_version_metadata_and_cache_identity_consistency`.

### 3. Hash-Verified Supply Chain & Reproducibility (`77484547`)
- Locked all Python dependency sets using `pip-compile --generate-hashes` across four lockfiles (`requirements/runtime.txt` compiling 4 direct dependencies + transitive `cffi` into 5 hash-pinned runtime packages, plus `requirements/dev.txt`, `requirements/build.txt`, and `requirements/lock.txt`).
- Enforced `./scripts/lock-dependencies.sh --check`, `pip-audit --strict` across all four lockfiles, CycloneDX runtime dependency SBOM generation (`infraflow-runtime-dependencies.cdx.json` with explicit tool/provider scope disclosure), Terraform `.terraform.lock.hcl` provider pinning, and `.github/dependabot.yml`.

### 4. Reconciled Multi-Repo Consumer Fleet (`a80abb70`)
- Verified progressive consumer fleet upgrades from `2ce0ddd5...` to `77484547406bee062a58ab7a6c18b07d0ed45379` across `infraflow-consumer-networking`, `infraflow-consumer-application`, and `infraflow-consumer-data-platform`.
- Reconciled `config/fleet-manifest.yaml` with `be51718f06a2662099500a710e93e6e8201b4f1c` verified rollback metadata and added negative tests rejecting invalid or mutable rollback/platform references (`tests/test_fleet_upgrades.py`).

### 5. Evidence-Backed Coverage Gate (`97c3b416`)
- Added `coverage.py` combined statement + branch coverage instrumentation (`--coverage --min-coverage 75.0` in `scripts/run-python-tests.py`) configured in `pyproject.toml` over `infraflow/` and `scripts/` with `COVERAGE_PROCESS_START` subprocess coverage.
- Added consistency cross-checks in `evaluate_coverage_gate()` rejecting tampered or internally inconsistent coverage percentage reports (`tests/test_coverage_gate_negative.py`) and preserved raw binary Key Encryption Key (KEK) boundaries in `scripts/kms-envelope.py`.

### 6. Modular Platform Architecture & Fail-Closed Fleet Governance (`e1df963a`)
- Decomposed the ~2,019-line `infraflow/cli.py` monolith into an acyclic 7-module package DAG (`constants.py`, `terminal.py`, `sanitization.py`, `environment.py`, `doctor.py`, `policy_enhancer.py`, `commands.py`) while preserving full backward-compatible facade exports on `infraflow.cli` and enforcing DAG invariants via AST inspection tests (`tests/test_modularization_and_portability.py`).
- Removed privileged CI `sudo` fixture setups and hardcoded machine/binary paths in favor of portable discovery (`INFRAFLOW_PLATFORM_DIR`, `INFRAFLOW_FLEET_ROOT`, `INFRAFLOW_CONFTEST_BIN`, `shutil.which`).
- Hardened uniform fleet layout discovery (`_select_uniform_layout`, preventing silent mixing of real checkouts with bundled test fixtures) and blocked `enforce_threshold=0.0` bypasses in `scripts/generate-compliance-dashboard.py` and `scripts/verify-operational-maturity.py` whenever a fleet is incomplete.

### 7. Professional Documentation & Governed Release Publication (`05a64b11` -> `98ba3a43`)
- Authored architecture diagrams (`docs/architecture/DIAGRAMS.md`), portfolio case study (`docs/portfolio/PROJECT-CASE-STUDY.md`), interactive 5–7 minute walkthrough (`docs/portfolio/DEMO-WALKTHROUGH.md`), interview Q&A, and reproducible setup guides (`README.md`, `CONTRIBUTING.md`, `docs/usage/CLI-GUIDE.md`, `docs/usage/CONSUMER-ONBOARDING.md`).
- Added `CHANGELOG.md`, synchronized all active CLI/package version references to `0.9.0`, and published [GitHub Release `v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) from verified `main` CI run `46825457314`.

---

## Known Limitations & Boundaries

- **Single-Host State Locking**: `LocalFSDriver` (`fcntl.flock` + durable HWM fencing counter) coordinates concurrency strictly on a single POSIX host; cross-runner locking requires cloud backends (`DynamoDB`, `Azure Blob Lease`, `GCS Preconditions`) planned post-`v0.9.0`.
- **Ephemeral SQLite Replay Ledger**: `.infraflow/plan_replay_ledger.db` is local SQLite storage and does not persist across disposable GitHub-hosted runner VMs without external persistence.
- **SBOM Scope**: `infraflow-runtime-dependencies.cdx.json` inventories Python runtime packages (`requirements/runtime.txt`) only; dev/build/lock Python packages, external CLI binaries, and Terraform providers are excluded and tracked separately via lockfiles and `.terraform.lock.hcl`.
- **Distribution Provenance & Build Determinism**: All published `v0.9.0` assets (`infraflow-0.9.0-py3-none-any.whl`, `infraflow-0.9.0.tar.gz`, `infraflow-runtime-dependencies.cdx.json`, `SBOM-SCOPE.md`, `SHA256SUMS.txt`) originate strictly from verified `main`-branch CI run `46825457314` against tagged commit `98ba3a430ee1d198ccf5c59872e82afe533fa0cf` (not PR temporary merge commits or local dev caches). Bit-for-bit deterministic rebuild equivalence across independent environments is not claimed.
- **Vulnerability Audit Framing**: Dependency audits via `pip-audit --strict` across all four lockfiles reported **no known vulnerabilities reported by the release-time audits**; this reflects point-in-time advisory database checks rather than claiming vulnerability-free software.
- **Offline Cloud & PR Simulation**: Cloud adapters, drift diffs (`scripts/simulate-drift.py`), and upgrade campaign orchestration (`scripts/orchestrate-campaign.py`) operate offline without calling live cloud provider APIs.

---

## Published Release Assets, Verification & Installation (`v0.9.0`)

Published assets attached to [GitHub Release `v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) (`tag` object `9c1f713f159bf49268b2df2b50c7a54ae4ea3caf` -> commit `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`):

| Public Asset Filename | Size (Bytes) | SHA-256 Digest |
|---|---:|---|
| `infraflow-0.9.0-py3-none-any.whl` | `334959` | `29ecf86dde4e5f61f54a5851f9723dbf7d85f75786f8ec2824295576be72a928` |
| `infraflow-0.9.0.tar.gz` | `496391` | `d5f444b4f096dbe3c03f117e66de42f4c3486202ed4a57d4cdf2e6cdc38d34a1` |
| `infraflow-runtime-dependencies.cdx.json` | `1816` | `f0f638f27c3f271d5b1a99a10e4a136eda6fe733becec730ef75a5a2b5cdb5fe` |
| `SBOM-SCOPE.md` | `846` | `44c71e97d6132b8de5b32dbcd7ac43d4b6115cda67a3696636d5feb571c1d893` |
| `SHA256SUMS.txt` | `374` | `70782daa463c6dc2b4b94f21d9dc9b968b7308a13d49a62b6ecb3d65cab217bd` |

### Verifying & Installing from GitHub Release Assets (`Python 3.10`–`3.12`)
```bash
# 1. Verify all four payload assets in the download directory
sha256sum -c SHA256SUMS.txt

# 2. Fetch hash-locked build and runtime requirements from tagged source v0.9.0
git clone --branch v0.9.0 --depth 1 https://github.com/TM-threemavithana/infraflow.git infraflow-v0.9.0-src

# 3. Create isolated venv and install hash-verified dependencies (PyPI downloads require internet unless cached)
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --require-hashes \
  -r infraflow-v0.9.0-src/requirements/build.txt \
  -r infraflow-v0.9.0-src/requirements/runtime.txt

# 4. Install verified wheel (or use --no-build-isolation --no-index on infraflow-0.9.0.tar.gz)
python3 -m pip install --no-deps --no-index infraflow-0.9.0-py3-none-any.whl
infraflow --version
```

---

## Post-Publication Metadata Reconciliation Boundary

Following publication of `v0.9.0`:
- A separate reconciliation commit updates **only** `current_release_tag` (`"v0.9.0"`) and `current_release_sha` (`"98ba3a430ee1d198ccf5c59872e82afe533fa0cf"`) in [`config/fleet-manifest.yaml`](../config/fleet-manifest.yaml), alongside `tests/test_fleet_upgrades.py` and active documentation.
- **That reconciliation commit is not the `v0.9.0` release commit**: the `v0.9.0` Git tag remains pinned to `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`, and the published wheel and source distribution retain the `config/fleet-manifest.yaml` snapshot bundled at build time (`98ba3a43...`) while `main` records the post-publication metadata update.
- **Consumer Deployment & Rollback References Preserved**:
  - `candidate_sha` / `approved_deployment_target_sha`: `77484547406bee062a58ab7a6c18b07d0ed45379`
  - Existing consumer `current_sha` and `target_sha` values across `infraflow-consumer-networking`, `infraflow-consumer-application`, and `infraflow-consumer-data-platform`
  - Known-good rollback SHA: `be51718f06a2662099500a710e93e6e8201b4f1c`
  - Rollout stage: `fleet-verified`

> [!IMPORTANT]
> **Future Consumer Upgrade Policy**: Any future consumer fleet upgrade from `77484547406bee062a58ab7a6c18b07d0ed45379` to `v0.9.0` is separate from release publication and requires dedicated staged rollout authorization (Canary followed by Progressive verification).
