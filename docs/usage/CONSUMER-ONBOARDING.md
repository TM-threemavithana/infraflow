# InfraFlow Self-Service Consumer Onboarding Tutorial & Guide

**Tooling:** `infraflow` CLI (`0.9.0` published release package; `doctor`, `init`, `validate`, `register`, `drift`, `upgrade`, `lock`)
**Latest Published Platform Release:** [`v0.9.0`](https://github.com/TM-threemavithana/infraflow/releases/tag/v0.9.0) (`98ba3a430ee1d198ccf5c59872e82afe533fa0cf`) | **Approved Consumer Deployment Target:** `77484547406bee062a58ab7a6c18b07d0ed45379` (any future consumer upgrade to `v0.9.0` requires separate staged rollout authorization)

Welcome to the **InfraFlow Developer Quick Start & Consumer Onboarding Guide**. Follow these steps to install InfraFlow in an isolated Python environment, verify your workstation, scaffold and test AWS/Azure/GCP consumer modules offline (\$0.00 spend), connect caller workflows to reusable workflows, and run the local quality suite. For low-level manual workflow contracts across existing repositories, see [`../adoption/CONSUMER-ONBOARDING-GUIDE.md`](../adoption/CONSUMER-ONBOARDING-GUIDE.md).

---

## 1. Prerequisites, Installation & Core Tenets

### Required vs. Optional Tooling
- **Required for CLI & Python Tests**: Python `3.10+` (`3.12` recommended), PEP 517 build tooling in [`../../requirements/build.txt`](../../requirements/build.txt) (`setuptools`, `wheel`), and [`../../requirements/runtime.txt`](../../requirements/runtime.txt) (**5 total hash-locked packages**: 4 direct dependencies declared in [`../../pyproject.toml`](../../pyproject.toml)—`PyYAML`, `cryptography`, `pycparser`, `typing-extensions`—plus transitive `cffi`). Dev/test packages live in [`../../requirements/dev.txt`](../../requirements/dev.txt).
- **Optional External Binaries** (required for local Terraform/OPA/CI security verification): `terraform >= 1.6.0`, `git >= 2.0`, `conftest`, `opa`, `tflint`, `trivy`, `actionlint`, `zizmor`, `gitleaks`. Live cloud credentials (`AWS_*`, `AZURE_*`, `GCP_*`) are **never required**.

```bash
# Linux / macOS / WSL2 (Bash) — works across Python 3.10, 3.11, and 3.12
git clone https://github.com/TM-threemavithana/infraflow.git
cd infraflow

python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt
python3 -m pip install --no-deps --no-build-isolation -e .
```

```powershell
# Windows PowerShell equivalent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt
python -m pip install --no-deps --no-build-isolation -e .
```
Standard unpinned alternative inside an active virtualenv: `python3 -m pip install -e .` (`python -m pip install -e .` on Windows).

### Core Onboarding Tenets
1. **\$0.00 Cloud Spending Guarantee:** Everything initializes, validates, and tests locally and offline with zero billable cloud API calls.
2. **Immutable Platform Pinning:** Workflows must pin immutable 40-character commit SHAs (e.g. `@77484547406bee062a58ab7a6c18b07d0ed45379` for upgraded fleet consumers, or auto-discovered `HEAD` during `infraflow init`). Mutable `@main` / `@v1` tags are forbidden.
3. **Fail-Closed Overwrite Protection:** The CLI never overwrites an existing non-empty directory unless `--force` is specified.
4. **Least-Privilege Token Permissions:** Caller PR workflows use `permissions: contents: read` with zero `secrets: inherit`.
5. **Central Fleet Registration:** Registration into `config/fleet-manifest.yaml` validates schemas and enforces global consumer ID / repo uniqueness.

---

## 2. Step-by-Step Onboarding Tutorial

### Step 1: Verify Local Environment Readiness
Ensure your developer environment has required dependencies installed:
```bash
infraflow doctor
```
If any warnings appear, resolve them before proceeding.

---

### Step 2: Scaffold a New Infrastructure Repository (`infraflow init`)

You can scaffold a consumer project interactively or non-interactively.

#### Option A: Interactive Wizard
```bash
infraflow init --interactive
```
The wizard will guide you through entering:
- **Consumer Identifier:** e.g. `billing-platform`
- **Target Cloud Adapter:** `aws`, `azure`, `gcp`, or `provider-neutral`
- **Deployment Environment:** `dev`, `staging`, or `prod`
- **Owning Team:** e.g. `billing-engineering`
- **Workload Category:** `application`, `networking`, `data-platform`, `general`
- **Destination Directory:** e.g. `./billing-platform`

#### Option B: Non-Interactive CLI Command

**AWS Workload Example:**
```bash
infraflow init \
  --name billing-platform \
  --adapter aws \
  --environment dev \
  --workload-type application \
  --team billing-team \
  --output-dir ./billing-platform
```

**Azure Workload Example:**
```bash
infraflow init \
  --name identity-service \
  --adapter azure \
  --environment dev \
  --workload-type application \
  --team security-team \
  --output-dir ./identity-service
```

**GCP Workload Example:**
```bash
infraflow init \
  --name analytics-pipeline \
  --adapter gcp \
  --environment dev \
  --workload-type data-platform \
  --team data-eng \
  --output-dir ./analytics-pipeline
```

---

### Step 3: Inspect the Generated Project Structure

The generated repository is fully organized and ready for CI/CD:
```text
billing-platform/
├── .github/
│   └── workflows/
│       └── infraflow-ci.yml        # CI/CD pipeline calling immutable reusable workflows
├── terraform/
│   ├── versions.tf                 # Terraform >= 1.6.0 constraint
│   ├── main.tf                     # 100% cloud-free testable module (terraform_data)
│   ├── variables.tf                # Standard workload variables and mandatory tags
│   ├── outputs.tf                  # Workload IDs and metadata outputs
│   └── tests/
│       └── unit.tftest.hcl         # Native offline unit tests
├── policies/
│   └── local_governance.rego       # Consumer-local Rego policy template
├── infraflow.config.yaml           # Schema v1.0 governance contract
├── .infraflow-metadata.json        # Scaffolding timestamp and template metadata
└── README.md                       # Consumer project landing page
```

---

### Step 4: Run Offline Unit Tests

Save the InfraFlow repository root path, navigate into `billing-platform/terraform`, run native Terraform unit tests without cloud credentials, and return to the InfraFlow repository root:
```bash
INFRAFLOW_REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "${INFRAFLOW_REPO_ROOT}/billing-platform/terraform"
terraform init -backend=false
terraform test
cd "${INFRAFLOW_REPO_ROOT}"
```
**Expected Output:**
```
tests/unit.tftest.hcl... in progress
  run "verify_workload_defaults"... pass
tests/unit.tftest.hcl... tearing down
tests/unit.tftest.hcl... pass

Success! 1 passed, 0 failed.
```

---

### Step 4.5: Explore Reference Cloud-Free Modules (AWS, Azure, GCP)

From the InfraFlow repository root (`${INFRAFLOW_REPO_ROOT}`), inspect and run the bundled cloud-free reference modules under [`../../examples/`](../../examples/) (`aws-reference-module`, `azure-reference-module`, `gcp-reference-module`, `cloud-free-module`, `consumer-workflow`):

```bash
# Ensure working directory is the InfraFlow repository root
cd "${INFRAFLOW_REPO_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"

# Validate and test AWS, Azure, and GCP reference modules offline ($0.00 spend)
for mod in aws-reference-module azure-reference-module gcp-reference-module cloud-free-module; do
  (cd "examples/${mod}" && terraform init -backend=false && terraform validate && terraform test)
done
```

### Step 4.6: Run Local Quality Verification Suite

```bash
# Still at InfraFlow repository root:
# 1. Full Python regression suite with coverage gate (>= 75%) [requires requirements/dev.txt]
python3 scripts/run-python-tests.py --tests-dir tests --reports-dir reports --coverage --min-coverage 75.0

# 2. All 213 OPA / Conftest policy unit tests
conftest verify --policy policies/

# 3. Full local quality suite (optional binaries checked cleanly)
./scripts/validate-local.sh
```

**Common Onboarding Failure Conditions**:
- Missing `infraflow.config.yaml` or unpinned `@main` / `@v0.8.0` workflow ref -> `infraflow validate` exits `1`.
- Requesting `enable-*-auth: true` or `id-token: write` inside a `pull_request` workflow -> rejected by `governance-gate` (`SEC-02`) and OPA policies.
- Calling `--fleet-root <dir>` missing any consumer registered in `config/fleet-manifest.yaml` -> `upgrade`, `generate-compliance-dashboard.py`, and `verify-operational-maturity.py` fail closed (`exit 1`) without substituting fixtures.

---

### Step 5: Validate Consumer Governance Contract

Run the InfraFlow governance validator against your configuration:
```bash
infraflow validate --config billing-platform/infraflow.config.yaml
```
**Expected Output:**
```
======================================================================
  [ PASS ] Config Schema: No unknown keys
  [ PASS ] Contract Version: Valid (1.0)
  [ PASS ] Consumer Identity: Valid (billing-platform)
  [ PASS ] Consumer Team: Valid (billing-team)
  [ PASS ] Workload Type: Valid (application)
  [ PASS ] Environment: Valid (dev)
  [ PASS ] Adapter: Valid (aws)
  [ PASS ] Platform Reference: Canonical (TM-threemavithana/infraflow)
  [ PASS ] Platform Pinning: Immutable 40-char SHA (77484547...)
  [ PASS ] Terraform Version: Valid (1.10.4)
  [ PASS ] Terraform Directory: Path format valid ('terraform')
  [ PASS ] Security Controls: Mandatory scanners enforced
  [ PASS ] Security Controls: Deletion ceiling valid (10)
  [ PASS ] Terraform Workspace: Contained (4 .tf files found)
  [ PASS ] Workflow Pinning: Pinned to immutable SHA
  [ PASS ] Adapter Invocation: Expected workflow 'reusable-tf-aws.yml' invoked
======================================================================
Total Checks: 17 | Passed: 17 | Failed: 0
>>> ALL CONSUMER ONBOARDING CHECKS PASSED <<<
```

---

### Step 6: Preview Fleet Registration (Dry-Run)

Before modifying the central fleet manifest, generate a safe preview diff:
```bash
infraflow register \
  --config billing-platform/infraflow.config.yaml \
  --dry-run
```
**Expected Output:**
```
==============================================================================
 InfraFlow Fleet Registration Preview (Dry-Run)
==============================================================================
Target Manifest:          /path/to/config/fleet-manifest.yaml
Consumer Identifier:      billing-platform
Repository Identity:      TM-threemavithana/infraflow-billing-platform
Target Adapter:           aws
Rollout Role:             progressive
Target Candidate SHA:     77484547...
Rollback Reference SHA:   be51718f...
Max Allowed Deletions:    10
Caller Workflow:          .github/workflows/infraflow-ci.yml
------------------------------------------------------------------------------
Existing Consumers:       3
Projected Total:          4
==============================================================================
[PREVIEW] Validation passed. Zero disk modifications made. Omit --dry-run to commit.
==============================================================================
```

---

### Step 7: Commit Fleet Registration

Atomically register the consumer into `config/fleet-manifest.yaml`:
```bash
infraflow register \
  --config billing-platform/infraflow.config.yaml \
  --stage progressive
```
**Expected Output:**
```
==============================================================================
✔ Consumer Registration Committed: billing-platform
==============================================================================
Target Manifest:          /path/to/config/fleet-manifest.yaml
Registered Repository:    TM-threemavithana/infraflow-billing-platform
Rollout Role:             progressive
Status:                   registered
Fleet Consumers Total:    4 (previously 3)
==============================================================================
```

---

## 3. Security Boundaries & Guardrails

| Boundary / Guard | Mechanism | Failure Behavior |
|---|---|---|
| **Overwrite Safeguard** | `ConsumerScaffolder` checks for existing files | Refuses fail-closed unless `--force` is provided. |
| **Identity Validation** | Regex `^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$` | Exits with security exit code 2 on malformed names. |
| **Repository Uniqueness** | `ConsumerRegistrar` scans existing manifest entries | Rejects duplicate repository identities or consumer IDs (exit code 1). |
| **Path Traversal Guard** | Checks for `..` in all input path strings | Rejects paths attempting directory escape (exit code 2). |
| **Symlink Rejection** | `is_symlink()` and `os.path.islink()` | Rejects symbolic links fail-closed across all inputs (exit code 2). |
| **Atomic File Update** | `NamedTemporaryFile` + `fsync` + schema verification + `os.replace` | Guarantees zero manifest corruption; rolls back automatically on error. |
