# InfraFlow — Technical Interview Preparation Guide

This guide provides **18 realistic technical interview questions** designed to test architectural reasoning, trade-offs, security depth, and operational realism—each paired with an evidence-based answer grounded directly in the InfraFlow codebase.

---

### Q1. Why did you build InfraFlow as a four-tier reusable workflow and CLI platform instead of just writing Terraform modules?
**Answer Outline**:
- Application teams rarely fail only on HCL syntax; they fail on pipeline drift, leaked static secrets, missing OPA gates, and unsafe plan-to-apply transitions across dozens of repos.
- InfraFlow separates **reusable CI/CD + cloud adapters** (`.github/workflows/reusable-tf-*.yml`) from consumer code via an explicit YAML contract (`infraflow.config.yaml`) and pairs it with a modular Python platform CLI (`infraflow`) for local pre-flight parity, manifest governance, compliance dashboards, and staged upgrades.

### Q2. Why enforce 40-character SHA pinning on reusable workflows instead of `@v0.8.0` release tags or `@main`?
**Answer Outline**:
- Git tags and branches are mutable pointers (`git tag -f` / force-push could swap execution code downstream without updating caller repos).
- `validate-consumer.py`, `reusable-tf-governance.yml`, and `zizmor` reject mutable refs (`@main`, `@v1`) and require exact 40-hex commit SHAs (e.g. `77484547406bee062a58ab7a6c18b07d0ed45379` with `# v0.8.0` comment for human readability). Furthermore, `reusable-tf-plan.yml` derives platform identity from `github.workflow_repository` and `github.workflow_sha` rather than trusting caller-supplied `platform-ref` inputs.

### Q3. How does InfraFlow enforce trust isolation between untrusted PR planning and privileged apply stages?
**Answer Outline**:
- Pull requests trigger with least-privilege `permissions: contents: read`, block `pull_request_target` and `secrets: inherit`, and trigger the `SEC-02` gate that aborts immediately if `enable-*-auth: true` is passed on a PR.
- Speculative `plan` runs `-lock=false` offline/read-only, evaluates `213` Rego rules and blast-radius limits, and seals output with cryptographic provenance so `apply` (on protected `main` under environment rules) verifies no tampering or replay occurred.

### Q4. How does your OIDC model work across AWS, Azure, and GCP, and what is actually tested vs. simulated?
**Answer Outline**:
- Each adapter workflow configures standard federated trust contracts (`sts.amazonaws.com` IAM OIDC, `api://AzureADTokenExchange` Entra WIF, `iam.googleapis.com` GCP WIF) alongside backend policies (`policies/aws/`, `policies/azure/`, `policies/gcp/`).
- Honest boundary: To preserve \$0.00 spend and zero live credentials, local and CI harnesses verify HCL contracts, OIDC policies, negative adversarial vectors, and `mock_provider` `.tftest.hcl` modules offline rather than exchanging real STS tokens with cloud accounts.

### Q5. Why wasn't Rego substring matching enough for destructive resource protection, and how did you fix it?
**Answer Outline**:
- Checking if a resource address contained words like `"decommission"` allowed an attacker or careless author to bypass deletion blocks just by renaming/aliasing resource addresses.
- `policies/common/critical_resources.rego` and `scripts/assess-destruction.py` require an explicit schema-validated `infraflow_authorization` payload (`infraflow-destruction-confirmation-v1`) bound to plan context and reject generic bypass strings like `true`, `confirm`, or `force`.

### Q6. How do `SecretScanner` and `SecretSanitizer` complement `gitleaks`?
**Answer Outline**:
- `gitleaks` audits repository history and files locally/CI, while `infraflow/scanner.py` (`scripts/scan-secrets.py --strict`) runs pre-plan in consumer pipelines with binary/encrypted-envelope exclusions and Terraform interpolation filtering (`${var.*}`).
- `SecretSanitizer` (`infraflow/sanitization.py`) runs defensively on CLI output, structured telemetry events, compliance reports, and operational maturity JSON so masked outputs (`AKIA********************`) never expose credentials even inside diagnostics.

### Q7. How do you guarantee reproducible Python dependencies across developer laptops and CI runners?
**Answer Outline**:
- `requirements/*.in` and `pyproject.toml` compile via `pip-compile --generate-hashes` into four separate lockfiles (`runtime.txt`, `dev.txt`, `build.txt`, `lock.txt`).
- All installs use `--require-hashes` (supplying PEP 517 tooling via `requirements/build.txt` alongside `requirements/runtime.txt`); CI enforces `./scripts/lock-dependencies.sh --check` (preventing un-synced `.in`/`.txt` edits), runs `pip-audit --strict` across all four lockfiles, and publishes a CycloneDX SBOM artifact. Separating `runtime.txt` (5 total locked runtime packages: 4 direct dependencies plus transitive `cffi`) from `dev.txt` keeps the distributed wheel lightweight.

### Q8. How does InfraFlow detect tampered or replayed Terraform plans between `plan` and `apply`?
**Answer Outline**:
- **Tampering**: `scripts/verify-plan-integrity.py` canonicalizes plan JSON, computes SHA-256 digests, and wraps provenance in an Ed25519 in-toto DSSE envelope. Any byte change fails signature verification. `scripts/kms-envelope.py` adds AES-256-GCM envelope encryption.
- **Replay & Ordering**: `scripts/verify-plan-lifecycle.py` persists plan reservations (`RESERVED` -> `CONSUMED` / `FAILED` / `OUTCOME_UNCERTAIN` / `INTERRUPTED`) in an ACID SQLite ledger coupled with monotonic fencing tokens so stale or duplicate plan runs are rejected (`STALE_FENCING_TOKEN`).

### Q9. Walk through `LocalFSDriver` distributed locking—and tell me honestly where it breaks down.
**Answer Outline**:
- `infraflow/locking.py` acquires kernel `fcntl.flock` locks scoped by canonical backend key (`provider:workspace:env`), tracks leases/TTL (`900s` default) + heartbeat monitoring, and increments a durable 64-bit High-Water Mark (HWM) fencing counter per target so delayed processes cannot hold stale authority.
- **Honest breakdown**: `LocalFSDriver` and the local SQLite replay ledger operate strictly on a single POSIX host. They do **not** coordinate across separate ephemeral GitHub-hosted runner VMs—which is why CI/production relies on GitHub `concurrency` groups and native Terraform backend locking (`DynamoDB`, `Azure Blob Lease`, `GCS Preconditions`) until cloud lock drivers are built.

### Q10. Why build `infraflow/cli.py` and decompose it into a Phase 7 DAG while leaving `infraflow/locking.py` at ~1,649 lines?
**Answer Outline**:
- `cli.py` previously exceeded ~2,019 lines mixing unrelated concerns (terminal ANSI colors, regex secret scrubbing, binary discovery, OPA error parsing, 12-check diagnostics, and 7 subcommand handlers). Splitting into 7 single-purpose modules in a strict acyclic graph (`constants`/`sanitization`/`terminal`/`policy_enhancer` -> `environment` -> `doctor` -> `commands` -> `cli.py` facade) improved unit isolation and testability while preserving all `53` `__all__` exports and monkeypatch targets via `resolve_facade_attr()`.
- By contrast, `locking.py` is already one cohesive concurrency/driver domain whose lock records and exceptions are pickled across multiprocessing tests, and `scripts/validate-terraform-safety.py` is executed standalone without `infraflow` on `PYTHONPATH`. Splitting them purely for line-count metrics would increase indirection and security-review surface without real benefit.

### Q11. How do Canary upgrades and transactional rollback work across the three consumer repositories?
**Answer Outline**:
- `config/fleet-manifest.yaml` tracks each consumer's `role` (`canary` vs `progressive`), `adapter`, `current_sha`, `target_sha`, and `rollback_sha`.
- `plan-fleet-upgrade.py` and `orchestrate-campaign.py` enforce `CANARY` (`infraflow-consumer-networking`) verification before allowing `PROGRESSIVE` upgrades (`infraflow-consumer-application`, `infraflow-consumer-data-platform`).
- On gate failure, `--rollback` reverts `infraflow.config.yaml` and caller `.github/workflows/` to `rollback_sha` (`be51718f...`), re-validating schema/workflow parity afterward.

### Q12. Describe a real defect you caught and fixed during fleet discovery hardening.
**Answer Outline**:
- Two subtle fail-open bugs existed:
  1. Per-consumer fallback allowed an incomplete `--fleet-root` containing 2 repo clones to silently pull the 3rd consumer from bundled `fixtures/consumers/`, and `"."` was converted to `None` (triggering fixture auto-discovery). Fixed via `_select_uniform_layout()` enforcing one uniform layout fleet-wide and keeping any non-`None` `Path` (including `.`) strictly authoritative.
  2. When `--fleet-root` pointed to an incomplete directory and `--enforce-threshold` defaulted to `0.0`, `generate-compliance-dashboard.py` returned exit `0`, and `verify-operational-maturity.py` could mark Pillar 2 `PASS` if threshold was `0.0`. Both now enforce `fleet_is_complete` and missing-consumer checks independently of `enforce_threshold` while leaving complete-fleet informational score reporting intact.

### Q13. Why does InfraFlow measure combined statement + branch coverage (`>= 75%`) and reject skipped tests?
**Answer Outline**:
- Statement-only coverage misses untested `else`/error branches on fail-closed security paths, so `pyproject.toml` configures `branch = true` and subprocess tracing (`COVERAGE_PROCESS_START`).
- `scripts/run-python-tests.py` fails closed on `0` discovered tests, skipped tests, expected failures, and inconsistent coverage JSON totals (reconciling `percent_covered` directly against `covered_lines` + `covered_branches`) so quality metrics cannot silently degrade.

### Q14. What trade-off did you make by storing cryptographic keys in software vs. live KMS?
**Answer Outline**:
- Using generated ECDSA/Ed25519/AES software keys inside `scripts/kms-envelope.py` and `verify-plan-integrity.py` makes the entire cryptographic attestation and envelope encryption flow deterministic and verifiable locally with zero cloud dependencies, at the cost of requiring KMS Key ARN / Key Vault URI wiring before trusting key custody in a live production tenant.

### Q15. How do standalone wheel and sdist tests prove portability beyond your local repo checkout?
**Answer Outline**:
- Phase 7 eliminated hardcoded developer paths and CI `sudo` fixture setups. `tests/test_standalone_packaging.py` builds both `.whl` and `.tar.gz` offline (`--no-isolation`), installs them into clean virtualenvs with only runtime deps across Python `3.10`–`3.12`, `cd`s outside the git repo, and executes all 7 CLI subcommands (verifying bundled scripts, Rego policies, templates, build SHA metadata, and user-state lock dir resolution).

### Q16. How would you evolve InfraFlow from a single-host/offline platform to production multi-team enterprise use?
**Answer Outline**:
- Configure live OIDC trust policies on AWS/Azure/GCP accounts and provision real S3/Blob/GCS state backends.
- Swap `LocalFSDriver` and local SQLite ledger for a shared cloud backend (`DynamoDB` / `GCS` conditional writes or `PostgreSQL`/managed database) so cross-runner locking and replay state persist across ephemeral runner VMs.
- Enable multi-reviewer approvals (`required_approving_review_count >= 1` + `require_code_owner_review: true`) on Ruleset `28389602`.

### Q17. Why keep 213 Rego tests and 886 Python tests in CI on every PR? Doesn't that slow iteration?
**Answer Outline**:
- `opa test` / `conftest verify` runs all `213` Rego tests in under 10 seconds, and the entire `886`-test branch-coverage Python run finishes in ~2.5–3 minutes on GitHub Actions alongside parallel packaging and Terraform jobs—keeping fast feedback while protecting every fail-closed invariant.

### Q18. What is the single biggest honest limitation a reviewer should understand before deploying InfraFlow in production?
**Answer Outline**:
- InfraFlow is thoroughly verified as an **offline, cloud-free platform and governance harness** (`mock_provider`, fixture state snapshots, single-host `flock`, software test keys), and ruleset `28389602` runs with 0 required approving reviewers for solo development. Moving to production requires wiring real cloud KMS keys, OIDC IAM roles, persistent cross-runner state/locking, and human PR approval requirements.
