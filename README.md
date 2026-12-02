# InfraFlow — Security-Governed Multi-Cloud Infrastructure Delivery Platform

[![InfraFlow CI](https://github.com/TM-threemavithana/infraflow/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/TM-threemavithana/infraflow/actions/workflows/ci.yml)
[![Fleet Observability](https://github.com/TM-threemavithana/infraflow/actions/workflows/fleet-observability.yml/badge.svg?branch=main)](https://github.com/TM-threemavithana/infraflow/actions/workflows/fleet-observability.yml)
[![Coverage Snapshot](https://img.shields.io/badge/Coverage_(Stmt%2BBranch)-76.60%25_(Gate_%E2%89%A575%25)-brightgreen.svg)](#testing-and-verification)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](pyproject.toml)
[![Terraform](https://img.shields.io/badge/Terraform-%3E%3D1.6.0-844FBA.svg)](https://www.terraform.io)
[![Release](https://img.shields.io/badge/Release-v0.9.0-blue.svg)](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**InfraFlow** is an Internal Developer Platform (IDP) for security-governed, multi-cloud Terraform CI/CD delivery, compliance auditing, and multi-repository fleet upgrade orchestration—built to execute **100% locally and in CI with zero live cloud credentials and \$0.00 cloud expenditure**.

[Overview](#executive-overview) · [Architecture](#architecture-overview) · [Adapters](#multi-cloud-adapters-aws-azure-gcp) · [Security](#security-architecture) · [Quick Start](#quick-start-and-local-demonstration) · [Verification](#testing-and-verification) · [Portfolio Docs](docs/portfolio/PROJECT-CASE-STUDY.md) · [Limitations](#limitations-and-production-readiness-boundaries)

---

## Executive Overview

Instead of allowing individual application and platform repositories to author ad-hoc Terraform pipelines with inconsistent security checks and static cloud credentials, InfraFlow centralizes delivery governance into **reusable GitHub Actions workflows** paired with a modular **Python CLI (`infraflow`)** and **OPA/Conftest policy gates**.

| Dimension | What InfraFlow Delivers |
|---|---|
| **Engineering Problem Solved** | Eliminates CI/CD pipeline sprawl, long-lived cloud credentials in CI, unverified or tamperable Terraform plan files, silent multi-repo workflow drift, uncoordinated platform upgrades, and cloud-sandbox billing in CI. |
| **Core Stack** | Python 3.10–3.12 (`pyyaml`, `cryptography`), Terraform `>= 1.6.0` (tested on `1.10.4` & `1.6.6`), OPA / Conftest, TFLint, Trivy, Actionlint, Zizmor, Gitleaks, SQLite, GitHub Actions `workflow_call` & Rulesets. |
| **Key Security & SRE Capabilities** | 40-char SHA pinning; OIDC identity topologies (AWS/Azure/GCP); 213 Rego policy tests; Ed25519 + DSSE plan provenance; AES-256-GCM envelope encryption; SQLite replay ledger; single-host monotonic fencing (`LocalFSDriver`); semantic destruction blast-radius guards; canary-gated staged fleet upgrades & atomic rollback. |
| **Verified Engineering Achievements** | **887 Python unit & adversarial tests** across Python 3.10–3.12 (**`76.60%` combined statement+branch coverage**, `>= 75%` fail-closed CI gate); **213 OPA/Conftest policy tests**; 4 hash-verified dependency lockfiles (`--require-hashes` + `pip-audit` + CycloneDX SBOM); active branch rulesets across platform + 3 upgraded consumer repositories; modular Phase 7 CLI architecture. |

> [!NOTE]
> **Cloud-Free Portfolio Scope Disclosure**: InfraFlow validates multi-cloud adapters, OIDC claim topologies, remote backend policies, plan attestation, distributed local locking, and fleet upgrades using Terraform `mock_provider` harnesses, offline state fixtures, and ephemeral software cryptographic keys. It has **not** been deployed to live, billable AWS, Azure, or GCP production accounts. See [Limitations and Production Readiness Boundaries](#limitations-and-production-readiness-boundaries).

---

## Engineering Problem and Platform Solution

| Fragmented Multi-Repo CI/CD | InfraFlow Platform Architecture |
|---|---|
| Per-repository copies of brittle GitHub Actions Terraform YAML | Versioned, SHA-pinned **reusable `workflow_call` contracts** across validate, security, plan, apply, and cloud adapters |
| Long-lived cloud keys stored as repository secrets | **OIDC workload identity federation** contracts for AWS IAM, Azure Entra ID, and GCP WIF (fail-closed if requested by untrusted PRs) |
| Unverified binary plans passed from PR checks to `apply` | Canonical plan serialization sealed with **Ed25519 DSSE provenance**, **AES-256-GCM envelope encryption**, and **ACID SQLite replay protection** |
| Substring or manual checks for accidental infrastructure deletion | **Semantic critical-resource OPA policies** plus structural blast-radius analysis requiring schema-validated authorization |
| Silent workflow drift & uncoordinated multi-repo upgrades | Central [`config/fleet-manifest.yaml`](config/fleet-manifest.yaml), fail-closed fleet completeness discovery, **canary-gated upgrades**, and one-command rollback |
| Machine-coupled scripts and fragmented Python helpers | Phase 7 **acyclic modular Python CLI (`infraflow`)** packaged cleanly via PEP 517/621 wheel & sdist |

---

## Architecture Overview

InfraFlow separates platform governance from consumer infrastructure repositories across **four cohesive tiers**:

1. **Tier 1 — Provider-Neutral CI/CD Core**: Syntax/test validation ([`reusable-tf-validate.yml`](.github/workflows/reusable-tf-validate.yml)), DevSecOps static scanning ([`reusable-tf-security.yml`](.github/workflows/reusable-tf-security.yml)), speculative plan generation + OPA + attestation ([`reusable-tf-plan.yml`](.github/workflows/reusable-tf-plan.yml)), and lock-guarded protected apply ([`reusable-tf-apply.yml`](.github/workflows/reusable-tf-apply.yml)).
2. **Tier 2 — Multi-Cloud Adapters**: AWS ([`reusable-tf-aws.yml`](.github/workflows/reusable-tf-aws.yml)), Azure ([`reusable-tf-azure.yml`](.github/workflows/reusable-tf-azure.yml)), and GCP ([`reusable-tf-gcp.yml`](.github/workflows/reusable-tf-gcp.yml)) workflows and provider-specific Rego policies.
3. **Tier 3 — Enterprise Governance & Fleet Adoption**: Consumer contract gate ([`reusable-tf-governance.yml`](.github/workflows/reusable-tf-governance.yml)), authoritative [`config/fleet-manifest.yaml`](config/fleet-manifest.yaml), [`scripts/plan-fleet-upgrade.py`](scripts/plan-fleet-upgrade.py), [`scripts/audit-consumer-fleet.py`](scripts/audit-consumer-fleet.py), and [`infraflow`](infraflow/cli.py) scaffolding/registration.
4. **Tier 4 — Operational Maturity & Verification (G09)**: Structured telemetry with secret scrubbing ([`scripts/emit-telemetry.py`](scripts/emit-telemetry.py)), 5-pillar compliance dashboard ([`scripts/generate-compliance-dashboard.py`](scripts/generate-compliance-dashboard.py)), 6-category state drift simulator ([`scripts/simulate-drift.py`](scripts/simulate-drift.py)), signed upgrade campaigns ([`scripts/orchestrate-campaign.py`](scripts/orchestrate-campaign.py)), and unified operational verifier ([`scripts/verify-operational-maturity.py`](scripts/verify-operational-maturity.py)).

```mermaid
flowchart LR
    subgraph Consumers["Consumer Repositories (Independent Repos)"]
        Net["infraflow-consumer-networking\n(AWS · Canary)"]
        App["infraflow-consumer-application\n(Azure · Progressive)"]
        Data["infraflow-consumer-data-platform\n(GCP · Progressive)"]
    end

    subgraph Platform["InfraFlow Central Platform (TM-threemavithana/infraflow)"]
        Gov["Governance & Contract Gate\nreusable-tf-governance.yml"]
        Core["Validate · Security · Plan · Apply\nreusable-tf-{validate,security,plan,apply}.yml"]
        Adapters["Cloud Adapters\nreusable-tf-{aws,azure,gcp}.yml"]
        Security["OPA (213 tests) · Ed25519 DSSE · AES-GCM · SQLite Replay · LocalFS Lock"]
        Maturity["CLI & Fleet Ops (infraflow · fleet-manifest.yaml · Compliance & Maturity Gates)"]
    end

    subgraph ValidationScope["Execution Boundary ($0.00 Cloud Spend)"]
        Offline["Terraform mock_provider · Fixture State Snapshots · LocalFS Posix Locks"]
    end

    Net & App & Data -->|"workflow_call @40-char SHA\n(contents: read)"| Gov
    Gov --> Core --> Adapters --> Security
    Maturity -->|"Audits · Upgrades · Dashboards\n(Fail-Closed Completeness)"| Consumers
    Adapters -.->|"Cloud-free speculative validation"| Offline
```

**Detailed Architecture Diagram Suite**: View all six editable system diagrams in [`docs/architecture/DIAGRAMS.md`](docs/architecture/DIAGRAMS.md) (Platform Topology, CI/CD Reusable Workflow Lifecycle, Multi-Cloud Adapters, Security & Approval Lifecycle, Fleet Upgrade & Rollback, and Phase 7 Modular Python Package DAG).

---

## Multi-Cloud Adapters (AWS, Azure, GCP)

| Capability | AWS Adapter | Azure Adapter | GCP Adapter |
|---|---|---|---|
| **Reusable Workflow** | [`reusable-tf-aws.yml`](.github/workflows/reusable-tf-aws.yml) | [`reusable-tf-azure.yml`](.github/workflows/reusable-tf-azure.yml) | [`reusable-tf-gcp.yml`](.github/workflows/reusable-tf-gcp.yml) |
| **Federated Auth Topology** | IAM OIDC (`sts.amazonaws.com`) | Entra ID WIF (`api://AzureADTokenExchange`) | Workload Identity Federation (`iam.googleapis.com`) |
| **State Backend Contract** | S3 (SSE-KMS/SSE-S3, versioning) + DynamoDB `LockID` | Azure Blob (`use_azuread_auth = true`, TLS 1.2) + Blob Leases | GCS (UBLA, KMS/GMEK, versioning) + Object Preconditions |
| **OPA Rego Namespaces** | [`policies/aws/`](policies/aws/) (`iam_oidc`, `s3`, `network`) | [`policies/azure/`](policies/azure/) (`entra_oidc`, `storage`, `storage_backend`) | [`policies/gcp/`](policies/gcp/) (`wif_oidc`, `storage`, `storage_backend`) |
| **Reference Example & Tests** | [`examples/aws-reference-module/`](examples/aws-reference-module/) | [`examples/azure-reference-module/`](examples/azure-reference-module/) | [`examples/gcp-reference-module/`](examples/gcp-reference-module/) |
| **Adapter Guide** | [`docs/adapters/aws-adapter-guide.md`](docs/adapters/aws-adapter-guide.md) | [`docs/adapters/azure-adapter-guide.md`](docs/adapters/azure-adapter-guide.md) | [`docs/adapters/gcp-adapter-guide.md`](docs/adapters/gcp-adapter-guide.md) |

All three adapters block live OIDC credential requests on untrusted pull requests (`SEC-02`) and validate resource and backend contracts offline using `mock_provider` blocks at \$0.00 cost. Deep comparison: [`docs/architecture/ADAPTERS.md`](docs/architecture/ADAPTERS.md).

---

## Security Architecture

InfraFlow layers preventative, cryptographic, and fail-closed controls across both platform and consumer pipelines:

1. **Supply Chain Immutability & Dependency Reproducibility**: Every GitHub Action and consumer workflow reference pins a 40-character hexadecimal commit SHA (audited by `actionlint` and `zizmor`). Python dependencies compile via `pip-compile --generate-hashes` across [`requirements/`](requirements/) (`runtime.txt`, `dev.txt`, `build.txt`, `lock.txt`), install with `--require-hashes`, pass `pip-audit --strict`, and generate a CycloneDX SBOM in CI.
2. **Secret Defense & Redaction**: [`infraflow/scanner.py`](infraflow/scanner.py) / [`scripts/scan-secrets.py`](scripts/scan-secrets.py) block hardcoded cloud keys, tokens, and private key blocks prior to planning, while `SecretSanitizer` scrubs credentials from CLI outputs, telemetry, and dashboards. `gitleaks` scans repository history continuously.
3. **Policy-as-Code & Semantic Destruction Guards**: `213` OPA/Rego tests validate AWS/Azure/GCP resource security, backend hardening, naming/tagging, and critical resource deletion/replacement blocking requiring signed `infraflow-destruction-confirmation-v1` payloads (`policies/common/critical_resources.rego` + [`scripts/assess-destruction.py`](scripts/assess-destruction.py)).
4. **Plan Provenance, Envelope Encryption & Replay Protection**: [`scripts/verify-plan-integrity.py`](scripts/verify-plan-integrity.py) signs plan digests with Ed25519 inside in-toto DSSE envelopes; [`scripts/kms-envelope.py`](scripts/kms-envelope.py) provides AES-256-GCM envelope encryption; [`scripts/verify-plan-lifecycle.py`](scripts/verify-plan-lifecycle.py) binds execution to monotonic fencing tokens inside an ACID SQLite replay ledger.
5. **Distributed Concurrency & Containment**: [`infraflow/locking.py`](infraflow/locking.py) enforces `fcntl.flock` mutual exclusion and durable high-water-mark fencing on a single host (`LocalFSDriver`). `PathValidator` rejects symlinks and `..` path traversal (exit code `2`).

Full security references: [`docs/security/security-architecture.md`](docs/security/security-architecture.md), [`docs/security/threat-model.md`](docs/security/threat-model.md), and [`docs/security/G10-CONSUMER-SECURITY.md`](docs/security/G10-CONSUMER-SECURITY.md).

---

## CI/CD, Fleet Governance, and Rollback Lifecycle

- **Multi-Repository Governance**: Consumer repositories (`infraflow-consumer-networking`, `infraflow-consumer-application`, `infraflow-consumer-data-platform`) currently track approved target SHA `77484547406bee062a58ab7a6c18b07d0ed45379` (with verified rollback baseline `be51718f06a2662099500a710e93e6e8201b4f1c`) in [`config/fleet-manifest.yaml`](config/fleet-manifest.yaml). Platform and all 3 consumer `main` branches enforce GitHub Rulesets (zero bypass actors).
- **Canary-First Upgrades & Atomic Rollback**: `infraflow upgrade` and [`scripts/orchestrate-campaign.py`](scripts/orchestrate-campaign.py) enforce `CANARY` validation (networking/AWS) before `PROGRESSIVE` rollout (application/Azure and data-platform/GCP) and restore `rollback_sha` cleanly if any gate fails.
- **Fail-Closed Completeness Across All Fleet Tools**: Audit, planning, campaign orchestration, compliance dashboard (`generate-compliance-dashboard.py`), and operational maturity (`verify-operational-maturity.py`) enforce uniform directory layouts across an authoritative `--fleet-root` / `INFRAFLOW_FLEET_ROOT` (never silently substituting test fixtures) and fail non-zero when registered consumers are missing—even when compliance threshold enforcement is set to `0.0`. Complete fleets with `--enforce-threshold 0.0` in the dashboard continue to produce informational JSON/Markdown/HTML posture reports without failing solely on score.

See [`docs/adoption/FLEET-UPGRADE-RUNBOOK.md`](docs/adoption/FLEET-UPGRADE-RUNBOOK.md) and [`docs/operations/G09-UPGRADE-CAMPAIGNS.md`](docs/operations/G09-UPGRADE-CAMPAIGNS.md).

---

## Quick Start and Local Demonstration

### Prerequisites
- **Required for Python CLI & unit tests**: Python `3.10+` (`3.12` recommended), `pip` / `venv`, PEP 517 build tooling from [`requirements/build.txt`](requirements/build.txt) (`setuptools`, `wheel`), and [`requirements/runtime.txt`](requirements/runtime.txt) (**5 total hash-locked packages**: 4 direct dependencies declared in [`pyproject.toml`](pyproject.toml)—`PyYAML`, `cryptography`, `pycparser`, `typing-extensions`—plus transitive `cffi`).
- **Optional binaries for full local IaC / CI security gates** (checked by `infraflow doctor`): `terraform` (`>= 1.6.0`), `conftest` / `opa`, `tflint`, `trivy`, `actionlint`, `zizmor`, and `gitleaks`. Missing optional binaries produce clear `WARN`/`FAIL` diagnostics without crashing CLI help or config commands.

### 1. Clone and Install in an Isolated Virtual Environment

```bash
# Linux / macOS / WSL2 (Bash)
git clone https://github.com/TM-threemavithana/infraflow.git
cd infraflow

python3 -m venv .venv
source .venv/bin/activate

# Reproducible hash-verified build + runtime install, then editable CLI (works on Python 3.10–3.12)
python3 -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt
python3 -m pip install --no-deps --no-build-isolation -e .

infraflow --version
infraflow doctor
```

<details>
<summary>Windows PowerShell equivalent &amp; standard pip alternative</summary>

```powershell
# Windows PowerShell (Python 3.10–3.12)
git clone https://github.com/TM-threemavithana/infraflow.git
cd infraflow

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt
python -m pip install --no-deps --no-build-isolation -e .

infraflow --version
infraflow doctor
```

Standard (unpinned build-isolated) alternative inside an active virtualenv: `python3 -m pip install -e .`.

</details>

### 2. Run the Offline Core CLI Workflow (\$0.00 Cloud Spend)

```bash
# 1. Scaffold a new cloud-free consumer project (cleanup /tmp/demo-app afterward)
infraflow init --name demo-app --adapter aws --env dev -o /tmp/demo-app

# 2. Validate consumer config + workflow pinning contract (17 checks)
infraflow validate --config /tmp/demo-app/infraflow.config.yaml

# 3. Demonstrate OPA policy rejection on an intentionally insecure AWS S3 fixture
infraflow validate \
  --policy-file policies/aws/s3.rego \
  --input-file fixtures/security/policies/invalid-aws/main.tf \
  --namespace aws.s3

# 4. Run offline multi-cloud drift comparison (expected vs observed JSON snapshot)
infraflow drift \
  -e fixtures/drift/aws/clean/expected.json \
  -o fixtures/drift/aws/clean/observed.json

# 5. Preview staged fleet upgrade plan using bundled fixtures and inspect local lock state
infraflow upgrade -m config/fleet-manifest.yaml --fleet-root fixtures/consumers --plan
infraflow lock inspect aws:networking:dev --lock-dir /tmp/demo-locks

# 6. Generate 5-pillar compliance dashboard & run 4-pillar operational maturity verification
python3 scripts/generate-compliance-dashboard.py \
  --manifest config/fleet-manifest.yaml \
  --fleet-root fixtures/consumers \
  --enforce-threshold 90.0
python3 scripts/verify-operational-maturity.py \
  --manifest config/fleet-manifest.yaml \
  --fleet-root fixtures/consumers \
  --enforce-threshold 90.0
```

Looking for a guided 5–7 minute technical interview demonstration with exact expected outputs? Follow [`docs/portfolio/DEMO-WALKTHROUGH.md`](docs/portfolio/DEMO-WALKTHROUGH.md) and [`docs/usage/CONSUMER-ONBOARDING.md`](docs/usage/CONSUMER-ONBOARDING.md).

---

## Testing and Verification

Every pull request and `main` commit passes fail-closed CI checks (`InfraFlow Required Quality Gate` and `Fleet Observability & Compliance Gate`):

| Test Harness / Gate | Measured CI Evidence | Scope & Enforcement | Status |
|---|---|---|---|
| **Python Unit & Adversarial Suite** | **887 Tests** (Python `3.10`, `3.11`, `3.12`) | Provenance signatures, envelope encryption, secret scanning, semantic destruction, `LocalFSDriver` multiprocessing locks, plan lifecycle replay ledger, packaging, CLI DAG modularization, fleet completeness & fail-closed gates | **PASS (0 skips / 0 errors)** |
| **Python Combined Coverage Gate** | **76.60% Combined** (`79.97%` Stmts / `68.41%` Branches) | `coverage.py` over `infraflow/` and `scripts/` across `9,411` statements and `3,872` branches (omitting `tests/*` & helper runner); enforced **`>= 75.00%`** on Python 3.12 CI | **PASS (Gate `>= 75.00%`)** |
| **OPA / Conftest Policy Suite** | **213 Tests** | AWS/Azure/GCP resource security, backend encryption/locking, naming/tags, critical-resource deletion & replacement blocking | **PASS (213/213)** |
| **Standalone Packaging Matrix** | **47 Packaging Tests** (`3.10`, `3.11`, `3.12`) | Offline `build` wheel & sdist contents, isolated venv install (runtime-only deps), outside-repo `infraflow` CLI execution | **PASS** |
| **Supply Chain, Workflows & Secrets** | **Clean** | `./scripts/lock-dependencies.sh --check`, `pip-audit --strict` (all 4 lockfiles), CycloneDX SBOM, `actionlint`, `zizmor`, `gitleaks` | **PASS (0 CVEs / 0 leaks)** |
| **Terraform Module Validation** | **5 Example Suites** | `terraform init -backend=false`, `terraform validate`, native `terraform test` across [`examples/`](examples/) | **PASS** |

<details>
<summary>Reproduce full test, coverage, policy, packaging, and audit checks locally</summary>

```bash
# Install dev & lock tooling from hash-verified lockfiles inside your venv
python3 -m pip install --require-hashes -r requirements/dev.txt -r requirements/build.txt -r requirements/lock.txt
python3 -m pip install --no-deps --no-build-isolation -e .

# 1. Precision Python test suite with fail-closed 0-skip accounting and >= 75.0% combined coverage
python3 scripts/run-python-tests.py --tests-dir tests --reports-dir reports --coverage --min-coverage 75.0

# 2. Standalone packaging & distribution verification
python3 -m unittest -v tests/test_standalone_packaging.py

# 3. OPA / Rego unit tests (both opa and conftest verify 213 tests)
opa test policies/
conftest verify --policy policies/

# 4. Dependency lockfile freshness & vulnerability audits
./scripts/lock-dependencies.sh --check
pip-audit -r requirements/runtime.txt --strict --disable-pip

# 5. Workflow linting, workflow security, and secret history audit
actionlint
zizmor -c .zizmor.yml --min-severity medium .github/workflows
gitleaks detect --source . --verbose
```

</details>

> [!NOTE]
> **Coverage Snapshot & Instrumentation Boundaries**: The README badge records the verified Python 3.12 CI snapshot (`76.60%` combined statement + branch coverage across `infraflow/` and `scripts/`, omitting `tests/*` and `scripts/run_azure_negative_tests.py`) paired with the CI threshold (`>= 75.00%` in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)). Subprocess invocations running `scripts/*.py` in the dev test environment are measured via `COVERAGE_PROCESS_START`, whereas isolated wheel/sdist tests install strictly runtime dependencies without `coverage`.

---

## Repository Structure

```text
.
├── .github/
│   ├── rulesets/                  # Active repository ruleset export (main-ruleset.json)
│   └── workflows/                 # CI, Fleet Observability, Core & Adapter reusable workflows
├── config/
│   └── fleet-manifest.yaml        # Authoritative multi-repo fleet registry & target SHAs
├── docs/
│   ├── adapters/                  # AWS, Azure, GCP adapter operational guides
│   ├── adoption/                  # Governance enforcement, fleet upgrade runbook, versioning
│   ├── architecture/              # 4-tier architecture, 6 Mermaid diagrams, Phase 7 & G10 specs
│   ├── evidence/                  # Milestone G04–G10 engineering & audit evidence reports
│   ├── operations/                # G09 upgrade campaigns & operational maturity guides
│   ├── planning/                  # Plan approval model, trust isolation, verification reports
│   ├── portfolio/                 # Demo walkthrough, project case study, interview & CV assets
│   ├── security/                  # Threat models, plan lifecycle, encryption, destruction & scanner docs
│   └── usage/                     # Unified CLI guide & self-service consumer onboarding tutorial
├── examples/                      # 5 cloud-free Terraform validation modules & .tftest.hcl suites
├── fixtures/                      # Consumer repository fixtures, drift snapshots, security fixtures
├── infraflow/                     # Canonical Phase 7 modular Python CLI package (PEP 561 typed)
│   ├── cli.py                     # Backward-compatible public facade & argparse dispatcher
│   ├── commands.py                # Subcommand handlers (doctor, init, validate, drift, upgrade, register, lock)
│   ├── constants.py               # Platform version, canonical repo ref, and exit codes
│   ├── doctor.py                  # 12-dimension non-destructive platform diagnostics engine
│   ├── environment.py             # Portable root, scripts, policies, binary & uniform fleet discovery
│   ├── locking.py                 # Single-host LocalFSDriver POSIX flock & monotonic fencing engine
│   ├── policy_enhancer.py         # OPA / Conftest violation enrichment & remediation formatter
│   ├── registrar.py               # Atomic fleet manifest registration engine
│   ├── resources/                 # Packaged scripts, policies, manifest, templates & build metadata
│   ├── sanitization.py            # Recursive credential scrubbing & fail-closed path validator
│   ├── scaffold.py                # Multi-cloud consumer repository scaffolding engine
│   ├── scanner.py                 # Consumer secret defense & credential scanner
│   └── terminal.py                # NO_COLOR / TTY-aware ANSI terminal formatting
├── policies/                      # OPA/Rego policies & 213 unit tests (aws, azure, gcp, common, governance, trust)
├── requirements/                  # Hash-locked build, runtime, dev & lock requirements + .in sources
├── scripts/                       # Standalone CI verification, encryption, replay ledger & fleet scripts
├── templates/                     # Consumer repository onboarding template files
├── tests/                         # 887 Python unit, integration & adversarial regression tests
├── CONTRIBUTING.md                # Contributor safety invariants & local gate instructions
├── LICENSE                        # Apache License 2.0
├── pyproject.toml                 # PEP 517/621 package metadata, console entrypoint & coverage config
└── README.md                      # Platform landing page
```

---

## Documentation Navigation

| Category | Key Documents |
|---|---|
| **Portfolio & Evaluation** | [`docs/portfolio/PROJECT-CASE-STUDY.md`](docs/portfolio/PROJECT-CASE-STUDY.md) · [`docs/portfolio/DEMO-WALKTHROUGH.md`](docs/portfolio/DEMO-WALKTHROUGH.md) · [`docs/portfolio/INTERVIEW-GUIDE.md`](docs/portfolio/INTERVIEW-GUIDE.md) · [`docs/portfolio/PORTFOLIO-SUMMARY.md`](docs/portfolio/PORTFOLIO-SUMMARY.md) |
| **Architecture & Diagrams** | [`docs/architecture/DIAGRAMS.md`](docs/architecture/DIAGRAMS.md) · [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) · [`docs/architecture/PHASE7-MODULARIZATION-AND-PORTABILITY.md`](docs/architecture/PHASE7-MODULARIZATION-AND-PORTABILITY.md) · [`docs/architecture/ADAPTERS.md`](docs/architecture/ADAPTERS.md) · [`docs/architecture/G10-CLI-ARCHITECTURE.md`](docs/architecture/G10-CLI-ARCHITECTURE.md) · [`docs/architecture/G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md`](docs/architecture/G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md) |
| **Developer Usage & Onboarding** | [`docs/usage/CLI-GUIDE.md`](docs/usage/CLI-GUIDE.md) · [`docs/usage/CONSUMER-ONBOARDING.md`](docs/usage/CONSUMER-ONBOARDING.md) · [`docs/adoption/CONSUMER-ONBOARDING-GUIDE.md`](docs/adoption/CONSUMER-ONBOARDING-GUIDE.md) · [`docs/adoption/FLEET-UPGRADE-RUNBOOK.md`](docs/adoption/FLEET-UPGRADE-RUNBOOK.md) · [`docs/adoption/PLATFORM-VERSIONING-AND-UPGRADES.md`](docs/adoption/PLATFORM-VERSIONING-AND-UPGRADES.md) |
| **Security & Operations** | [`docs/security/security-architecture.md`](docs/security/security-architecture.md) · [`docs/security/threat-model.md`](docs/security/threat-model.md) · [`docs/security/G06-PLAN-LIFECYCLE.md`](docs/security/G06-PLAN-LIFECYCLE.md) · [`docs/security/G06-PLAN-ENCRYPTION.md`](docs/security/G06-PLAN-ENCRYPTION.md) · [`docs/security/G10-CONSUMER-SECURITY.md`](docs/security/G10-CONSUMER-SECURITY.md) · [`docs/operations/G09-OPERATIONAL-MATURITY-VERIFICATION.md`](docs/operations/G09-OPERATIONAL-MATURITY-VERIFICATION.md) |
| **Milestones, Releases & Evidence** | [`CHANGELOG.md`](CHANGELOG.md) · [`docs/release-notes-v0.9.0.md`](docs/release-notes-v0.9.0.md) · [`docs/release-notes-v0.8.0.md`](docs/release-notes-v0.8.0.md) · [`docs/release-notes-v0.7.0.md`](docs/release-notes-v0.7.0.md) · [`docs/architecture/MILESTONES.md`](docs/architecture/MILESTONES.md) · [`docs/evidence/`](docs/evidence/) |

---

## Limitations and Production Readiness Boundaries

1. **Cloud-Free Simulation Scope**: All multi-cloud adapters, OIDC claim rules, remote backend contracts, and drift comparisons execute against Terraform `mock_provider` blocks and offline snapshots. InfraFlow has not been deployed to live AWS, Azure, or GCP accounts.
2. **Ephemeral Software Key Pairs vs. Cloud KMS**: Local harnesses use generated ECDSA/Ed25519/AES test keys rather than hardware-backed AWS KMS Key ARNs, Azure Key Vault URIs, or Cloud KMS key rings.
3. **Live OIDC Federated Trust Setup Required**: Reusable workflows declare standard OIDC actions and permission scoping, which require configuring cloud IAM federated identity trust relationships before running against real accounts.
4. **Local State Storage in Reference Fixtures**: Reference fixtures and tests avoid cloud backend calls; real deployments require provisioned S3, Azure Blob, or GCS state buckets with native locking enabled.
5. **Solo-Maintainer Review Boundary**: GitHub Ruleset `28389602` protects `main` against force pushes, deletions, and failed status checks (`bypass_actors: []`), with `required_approving_review_count: 0` configured for single-maintainer operation (`CODEOWNERS` routes paths without blocking self-authored merges).
6. **Plan Provenance Signatures vs. Canonical JSON Digests**: Speculative Terraform plans use Ed25519 digital signatures in in-toto DSSE envelopes (`scripts/verify-plan-integrity.py`), whereas upgrade campaigns and operational maturity reports use deterministic SHA-256 canonical integrity digests to detect mutation rather than asymmetric PKI signing.
7. **Simulated Drift & PR Metadata**: `simulate-drift.py` diffs expected/observed JSON files, and `orchestrate-campaign.py` creates local campaign state and simulated PR metadata rather than querying live cloud APIs or opening automated cross-repo PRs unassisted.
8. **Branch Protection Auditing Only**: `audit-consumer-fleet.py` inspects remote repository protection via GitHub API and never mutates organization settings.
9. **LocalFS Single-Host Lock Confinement**: `LocalFSDriver` (`fcntl.flock` + durable HWM counter) guarantees mutual exclusion on a single POSIX host only; cross-runner distributed locking awaits future cloud lock drivers (`DynamoDB`, `Azure Blob`, `GCS`).
10. **Ephemeral SQLite Replay Ledger on Hosted CI**: `.infraflow/plan_replay_ledger.db` is local SQLite storage and does not persist across disposable GitHub-hosted runner VMs without external storage.
11. **Best-Effort Workflow Cancellation Cleanup**: `if: cancelled()` traps attempt clean lock release during job teardown (`SIGINT` -> 7.5 s -> `SIGTERM` -> 2.5 s -> kill), falling back to lease TTL expiry (`900s` default) after hard VM crashes.
12. **Orthogonal Concurrency Layers**: Terraform native backend locking, GitHub Actions `concurrency` groups, and InfraFlow pre-execution locks remain independent defensive layers.
13. **Direct Python API vs. CLI/Pillar Enforcement**: Programmatic callers invoking `generate_compliance_report()` receive structured `fleet_is_complete` and `missing_consumers` fields without raising exceptions; fail-closed exit enforcement lives in `generate-compliance-dashboard.py` `main()` and `verify-operational-maturity.py` `verify_compliance_pillar()`.

---

## Roadmap, Contributing, and License

- **Completed**: Milestones `G01`–`G10.5.1` (Core CI/CD, DevSecOps Gates, Plan Attestation/Encryption/Replay, Multi-Cloud Adapters, Multi-Repo Adoption, Operational Maturity G09, Unified CLI & Distributed Local Locking G10, plus `v0.9.0` hardening, modularization, and release governance). Latest published GitHub release: [`v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) (release commit `98ba3a430ee1d198ccf5c59872e82afe533fa0cf`; see [`docs/release-notes-v0.9.0.md`](docs/release-notes-v0.9.0.md), [`CHANGELOG.md`](CHANGELOG.md)). Approved consumer fleet deployments remain pinned to `77484547406bee062a58ab7a6c18b07d0ed45379` (rollback `be51718f06a2662099500a710e93e6e8201b4f1c`) until separate staged rollout authorization; the immutable `v0.9.0` wheel/sdist retains the fleet manifest snapshot from its `98ba3a43...` build commit while `main` records post-publication release metadata.
- **Future Horizons (Post-`v0.9.0`)**: Cloud-backed distributed lock drivers (`DynamoDB`, `Azure Blob Lease`, `GCS Preconditions`) for cross-runner locking, external durable replay ledger storage, and live-account integration harnesses.
- **Contributing**: See [`CONTRIBUTING.md`](CONTRIBUTING.md) for local quality gate expectations and security invariants.
- **License**: Apache License, Version 2.0 — see [`LICENSE`](LICENSE).
