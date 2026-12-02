# InfraFlow — 5–7 Minute Interactive Demonstration Walkthrough

This walkthrough is designed for live technical interviews, portfolio evaluations, and engineering design reviews. Every command executes **locally with zero live cloud credentials and \$0.00 cloud expenditure**, demonstrating InfraFlow's developer experience, security gates, multi-cloud offline validation, and fail-closed fleet governance.

> [!NOTE]
> Sample outputs below come from actual verified local executions, with machine-specific workspace directories sanitized to `<repo-root>` or `/tmp/infraflow-demo`.

---

## Setup Before the Demo (~30 seconds)

```bash
# Linux / macOS / WSL2 (Python 3.10–3.12)
git clone https://github.com/TM-threemavithana/infraflow.git
cd infraflow

python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt
python3 -m pip install --no-deps --no-build-isolation -e .
```

On Windows PowerShell: create `.venv` (`python -m venv .venv`), activate (`.\.venv\Scripts\Activate.ps1`), and run `python -m pip install --require-hashes -r requirements/build.txt -r requirements/runtime.txt` followed by `python -m pip install --no-deps --no-build-isolation -e .` (or `pip install -e .` as an unpinned alternative).

`requirements/build.txt` provides PEP 517 build dependencies (`setuptools`, `wheel`), and `requirements/runtime.txt` locks 5 total runtime packages (4 direct dependencies—`PyYAML`, `cryptography`, `pycparser`, `typing-extensions`—plus transitive `cffi`). Optional external binaries (`terraform`, `conftest`, `opa`, `tflint`, `trivy`, `actionlint`, `zizmor`, `gitleaks`) enable Steps 5–6; Python CLI diagnostics and fleet governance run natively using the runtime lockfile.

---

## Beat 1 (0:00–1:00) — Engineering Problem & Architecture Overview

1. **Frame the problem**: Multi-repo Terraform fleets often suffer from copy-pasted CI workflows, static cloud secrets, unverified `.tfplan` artifacts, uncoordinated upgrades, and expensive cloud sandboxes.
2. **Show the architecture diagram**: Open [`../architecture/DIAGRAMS.md`](../architecture/DIAGRAMS.md) (Diagram 1 & Diagram 6) to highlight the four tiers, the consumer vs. platform trust boundary, and the strict acyclic Python package DAG under [`infraflow/`](../../infraflow/).

---

## Beat 2 (1:00–1:45) — Non-Destructive Platform Diagnostics

Verify the local toolchain across all 12 checks without mutating state:

```bash
infraflow --version
infraflow doctor
```

**Expected Output (Sanitized Real Run):**
```text
infraflow version 0.9.0 (commit: TM-threemavithana/infraflow)
==============================================================================
 InfraFlow Platform Diagnostic Engine (v0.9.0)
==============================================================================
[✔ PASS] Python Runtime (>= 3.10)
[✔ PASS] Terraform CLI (>= 1.6.0)
[✔ PASS] Git Version Control CLI
[✔ PASS] TFLint Security & Quality Linter
[✔ PASS] Trivy Vulnerability & IaC Scanner
[✔ PASS] Conftest Open Policy Agent (OPA)
[✔ PASS] Actionlint GitHub Actions Linter
[✔ PASS] Zizmor GitHub Actions Security Auditor
[✔ PASS] Platform Directory Hierarchy
[✔ PASS] Core Security & Governance Policies
[✔ PASS] Python Dependencies (PyYAML, Cryptography)
[✔ PASS] Repository & Git Workspace State
==============================================================================
Summary: 12 passed, 0 warning(s), 0 failure(s) — Overall: HEALTHY
==============================================================================
```

What this demonstrates: `infraflow doctor` checks Python/Terraform versions, optional security scanners (`PATH` + `~/.local/bin`), policy contracts, runtime dependencies, and clean Git posture in one command.

---

## Beat 3 (1:45–3:00) — Self-Service Consumer Scaffolding & Contract Validation

Scaffold a new AWS consumer project in `/tmp/infraflow-demo/demo-service` and validate its governance contract and workflow SHA pins:

```bash
mkdir -p /tmp/infraflow-demo
infraflow init \
  --name demo-service \
  --adapter aws \
  --environment dev \
  --workload-type application \
  --team platform-eng \
  --output-dir /tmp/infraflow-demo/demo-service

infraflow validate --config /tmp/infraflow-demo/demo-service/infraflow.config.yaml
```

**Expected Output (Sanitized Real Run):**
```text
✔ Consumer Project Scaffolding Successful: demo-service
Destination:     /tmp/infraflow-demo/demo-service
Cloud Adapter:   aws
Platform SHA:    e1df963a... (<full-40-char-sha>)
...
Total Checks: 17
Passed: 17 | Failed: 0 | Warnings: 0
>>> ALL CONSUMER ONBOARDING CHECKS PASSED <<<
```

What this demonstrates: Product teams get a compliant `infraflow.config.yaml`, SHA-pinned `.github/workflows/infraflow-ci.yml`, offline testable Terraform module, and local Rego policy without writing bespoke CI boilerplate.

---

## Beat 4 (3:00–4:15) — Secret Defense, OPA Policy Rejection & Remediation Enrichment

Show that InfraFlow blocks exposed credentials, catches policy violations via Conftest/OPA, and translates raw Rego output into actionable remediation:

```bash
# 1. Scan generated consumer directory with fail-closed --strict mode
python3 scripts/scan-secrets.py --target-dir /tmp/infraflow-demo/demo-service --strict

# 2. Evaluate an intentionally insecure S3 fixture (expects exit code 1)
infraflow validate \
  --policy-file policies/aws/s3.rego \
  --input-file fixtures/security/policies/invalid-aws/main.tf \
  --namespace aws.s3
```

**Expected Policy Rejection (Real Output):**
```text
✖ Policy Evaluation Failed: 1 violation(s) detected.
==============================================================================
[1] AWS-SEC-S3-ACL-001 (CRITICAL) — aws.s3
    Resource:    aws_s3_bucket.bad_acl_bucket
    Location:    <repo-root>/fixtures/security/policies/invalid-aws/main.tf:5
    Description: Resource 'aws_s3_bucket.bad_acl_bucket' must not specify public ACL 'public-read'
    Remediation: S3 buckets must not use public ACLs ('public-read', 'public-read-write', 'website'). Use private ACLs and IAM policies.
------------------------------------------------------------------------------
```

Then verify all `213` OPA/Conftest rules:

```bash
conftest verify --policy policies/
```

Expected: `213 tests, 213 passed, 0 warnings, 0 failures, 0 exceptions, 0 skipped`.

---

## Beat 5 (4:15–5:00) — Cloud-Free Terraform Validation (\$0.00 Spend)

Run native Terraform unit tests against both the scaffolded consumer module and the platform's cloud-free example module:

```bash
(cd /tmp/infraflow-demo/demo-service/terraform && terraform init -backend=false && terraform test)
(cd examples/cloud-free-module && terraform init -backend=false && terraform validate && terraform test)
rm -rf examples/cloud-free-module/.terraform
```

Expected: `1 passed, 0 failed` in the scaffolded consumer module and `6 passed, 0 failed` in `examples/cloud-free-module`—with zero AWS/Azure/GCP credentials configured.

---

## Beat 6 (5:00–6:15) — Fleet Governance, Fail-Closed Completeness, Lock Inspection & Rollback

Demonstrate multi-repository operational governance using bundled reference fixtures under `fixtures/consumers/` (`90.0%` baseline posture against [`config/fleet-manifest.yaml`](../../config/fleet-manifest.yaml)):

```bash
# 1. Validate central fleet manifest and preview Canary -> Progressive upgrade plan
infraflow validate -m config/fleet-manifest.yaml
infraflow upgrade -m config/fleet-manifest.yaml --fleet-root fixtures/consumers --plan

# 2. Simulate offline drift comparison (6 deterministic drift categories)
infraflow drift \
  -e fixtures/drift/aws/clean/expected.json \
  -o fixtures/drift/aws/clean/observed.json

# 3. Inspect single-host POSIX lock & durable high-water-mark (HWM) fencing counter
infraflow lock inspect aws:networking:dev --lock-dir /tmp/infraflow-demo/locks

# 4. Run 5-pillar compliance dashboard & 4-pillar operational maturity verification
python3 scripts/generate-compliance-dashboard.py \
  --manifest config/fleet-manifest.yaml \
  --fleet-root fixtures/consumers \
  --enforce-threshold 90.0

python3 scripts/verify-operational-maturity.py \
  --manifest config/fleet-manifest.yaml \
  --fleet-root fixtures/consumers \
  --enforce-threshold 90.0
```

**Expected Fleet Upgrade Plan & Operational Maturity Output (Real Run):**
```text
Target Candidate SHA: 77484547406bee062a58ab7a6c18b07d0ed45379
Rollback Reference:   be51718f06a2662099500a710e93e6e8201b4f1c
Stage 1 — Canary Rollout:
  • [UPGRADE] consumer-networking (aws): 2ce0ddd5 -> 77484547
Stage 2 — Progressive Rollout (Pending Canary Verification):
  • [UPGRADE] consumer-application (azure): 2ce0ddd5 -> 77484547
  • [UPGRADE] consumer-data-platform (gcp): 2ce0ddd5 -> 77484547

Status           : COMPLIANT_AND_VERIFIED
Compliance Score : 90.0% (Threshold: 90.0%)
  - Pillar 1: Fleet Observability & Structured Telemetry: PASS
  - Pillar 2: Central Fleet Compliance & Governance: PASS
  - Pillar 3: Multi-Cloud State & Speculative Drift Detection: PASS
  - Pillar 4: Automated Upgrade Campaigns & Lifecycle Tracking: PASS
```

### Bonus Fail-Closed Proof (~15s)
Show that InfraFlow never masks an incomplete fleet by substituting fixtures or allowing `0.0` threshold bypass:

```bash
mkdir -p /tmp/infraflow-demo/empty-fleet
python3 scripts/verify-operational-maturity.py \
  --manifest config/fleet-manifest.yaml \
  --fleet-root /tmp/infraflow-demo/empty-fleet \
  --enforce-threshold 0.0
```

Expected: exits non-zero (`1`), reports `NON_COMPLIANT`, and explicitly lists missing consumers `consumer-networking`, `consumer-application`, `consumer-data-platform`.

---

## Beat 7 (6:15–7:00) — CI Quality Gates, Rollback & Clean Teardown

Highlight the automated evidence enforced on `main` (GitHub Ruleset `28389602`):
- **Python Test & Coverage Gate** ([`scripts/run-python-tests.py`](../../scripts/run-python-tests.py)): `887` tests across Python `3.10`–`3.12` (`0` skips), `76.60%` combined statement+branch coverage vs `>= 75%` fail-closed threshold.
- **Supply Chain Integrity**: 4 hash-pinned lockfiles (`./scripts/lock-dependencies.sh --check`), `pip-audit --strict`, CycloneDX SBOM, `actionlint`, `zizmor`, and `gitleaks`.
- **Transactional Rollback**: `infraflow upgrade -m config/fleet-manifest.yaml --fleet-root <fleet> --rollback` restores every consumer's `infraflow.config.yaml` and caller workflows to `rollback_sha` (`be51718f...`).

### Cleanup

```bash
rm -rf /tmp/infraflow-demo
```
