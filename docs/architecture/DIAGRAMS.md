# InfraFlow Architecture Diagrams

This document provides six editable [Mermaid](https://mermaid.js.org/) architecture diagrams grounded directly in InfraFlow's workflows, OPA policies, Python modules, and multi-repository fleet contracts. Each diagram makes explicit the **trust boundaries**, **platform vs. consumer ownership**, **security/policy enforcement points**, and the **cloud-free speculative validation vs. live cloud operation boundary**.

---

## 1. High-Level InfraFlow Platform Architecture

Illustrates the four-tier platform architecture, repository ownership split, and the zero-cloud-spend validation boundary.

```mermaid
flowchart TB
    subgraph Consumers["Consumer Repositories (Independent GitHub Repos + Rulesets)"]
        Net["infraflow-consumer-networking\n(AWS · Canary Role)"]
        App["infraflow-consumer-application\n(Azure · Progressive Role)"]
        Data["infraflow-consumer-data-platform\n(GCP · Progressive Role)"]
    end

    subgraph PlatformRepo["InfraFlow Platform Repository (TM-threemavithana/infraflow · Ruleset 28389602)"]
        subgraph Tier3Gov["Tier 3: Governance & Fleet Registry"]
            Manifest["config/fleet-manifest.yaml\n(Target SHA: 77484547 · Rollback: be51718f)"]
            GovWF["reusable-tf-governance.yml\n(Contract + Pin + Containment Gate)"]
        end

        subgraph Tier1Core["Tier 1: Core Reusable Delivery Engine"]
            ValWF["reusable-tf-validate.yml\n(fmt · init · validate · .tftest.hcl)"]
            SecWF["reusable-tf-security.yml\n(TFLint · Trivy · Conftest · Zizmor)"]
            PlanWF["reusable-tf-plan.yml\n(Speculative Plan · OPA · Attestation)"]
            ApplyWF["reusable-tf-apply.yml\n(Envelope Decrypt · Replay · LocalFS Lock)"]
        end

        subgraph Tier2Adapters["Tier 2: Multi-Cloud Adapters"]
            AWSWF["reusable-tf-aws.yml\n(AWS OIDC + S3/DynamoDB Policy)"]
            AzWF["reusable-tf-azure.yml\n(Entra OIDC + Blob Policy)"]
            GCPWF["reusable-tf-gcp.yml\n(GCP WIF + GCS Policy)"]
        end

        subgraph Tier4Ops["Tier 4: Python CLI & Operational Maturity (infraflow / scripts)"]
            CLI["infraflow CLI\n(doctor · init · validate · drift · upgrade · register · lock)"]
            AuditOps["Compliance Dashboard · Drift Simulator · Upgrade Campaigns · Operational Maturity"]
        end
    end

    subgraph CloudFreeBoundary["Cloud-Free Validation Boundary ($0.00 Spend / Zero Static Secrets)"]
        OfflineHarnesses["Terraform mock_provider · Fixture State Snapshots · LocalFS POSIX Locks · Conftest OPA"]
    end

    subgraph FutureLiveCloud["Live Cloud Target Execution (Not Executed in Portfolio CI)"]
        LiveAPIs["Authenticated AWS / Azure / GCP APIs via Federated OIDC Trust"]
    end

    Net & App & Data -->|"workflow_call @40-char SHA\n(permissions: contents: read)"| GovWF
    GovWF --> ValWF --> SecWF --> Tier2Adapters --> PlanWF --> ApplyWF
    Manifest --> GovWF
    Manifest --> CLI
    CLI --> AuditOps
    AuditOps -->|"Fail-closed uniformity & audit"| Consumers
    PlanWF -.->|"Default local & CI validation"| OfflineHarnesses
    ApplyWF -.->|"Requires explicit OIDC trust + env approval"| FutureLiveCloud
```

---

## 2. CI/CD and Reusable Workflow Execution Lifecycle

Shows how a pull request or protected main workflow runs across platform self-testing and consumer caller workflows under strict input sanitization and SHA provenance.

```mermaid
sequenceDiagram
    autonumber
    actor Eng as "Infrastructure Engineer"
    participant Consumer as "Consumer Repo (.github/workflows/infraflow-ci.yml)"
    participant Gov as "Tier 3: reusable-tf-governance.yml"
    participant Adapter as "Tier 2: reusable-tf-{aws,azure,gcp}.yml"
    participant PlanSec as "Tier 1: validate + security + plan"
    participant CI as "InfraFlow Platform CI (.github/workflows/ci.yml)"

    Note over CI: Platform PRs/pushes enforce Python 3.10-3.12 (886 tests, >=75% cov),<br/>213 OPA tests, 46 packaging tests, 5 TF modules, actionlint, zizmor, pip-audit

    Eng->>Consumer: "Push PR branch changing Terraform / config"
    Consumer->>Gov: "Call @40-char SHA (permissions: contents: read)"
    Gov->>Gov: "Check infraflow.config.yaml schema, workspace containment, zero static secrets"
    alt "Untrusted PR or invalid pin/trigger (pull_request_target / @main)"
        Gov-->>Consumer: "Fail closed immediately (SEC violation)"
    end
    Gov-->>Consumer: "Governance contract PASS"
    Consumer->>Adapter: "Invoke matching adapter @40-char SHA (enable-*-auth: false on PR)"
    Adapter->>PlanSec: "Sanitize inputs (posix guard, no '..'), install SHA-pinned binaries"
    PlanSec->>PlanSec: "Run fmt, validate, .tftest.hcl, TFLint, Trivy, OPA Conftest (213 tests)"
    PlanSec->>PlanSec: "Generate offline speculative plan & Ed25519 DSSE attestation"
    PlanSec-->>Consumer: "Emit plan-status, security-status, authorization-status & PR summary"
    Note over Adapter: "Protected main merge unlocks optional apply phase under environment ruleset"
```

---

## 3. Multi-Cloud AWS, Azure, and GCP Adapter Architecture

Highlights provider parity across federated identity, state backends, concurrency primitives, and Rego namespaces—explicitly distinguishing offline mock validation from live cloud operations.

```mermaid
flowchart LR
    ConsumerCfg["infraflow.config.yaml\n(adapter: aws | azure | gcp)"]

    subgraph AWS["AWS Adapter (reusable-tf-aws.yml)"]
        AWSAuth["OIDC Model: IAM AssumeRole\n(sts.amazonaws.com)"]
        AWSBackend["State: S3 SSE-KMS + Versioning\nLock: DynamoDB LockID"]
        AWSPolicy["policies/aws/\niam_oidc.rego · s3.rego · network.rego"]
    end

    subgraph Azure["Azure Adapter (reusable-tf-azure.yml)"]
        AzAuth["OIDC Model: Entra ID WIF\n(api://AzureADTokenExchange)"]
        AzBackend["State: Blob Storage (azuread_auth, TLS 1.2)\nLock: Blob Lease"]
        AzPolicy["policies/azure/\nentra_oidc.rego · storage.rego · storage_backend.rego"]
    end

    subgraph GCP["GCP Adapter (reusable-tf-gcp.yml)"]
        GCPAuth["OIDC Model: Google WIF\n(iam.googleapis.com)"]
        GCPBackend["State: GCS (UBLA, KMS, Versioning)\nLock: Object Generation Precondition"]
        GCPPolicy["policies/gcp/\nwif_oidc.rego · storage.rego · storage_backend.rego"]
    end

    subgraph OfflineSim["Cloud-Free Verification Harness ($0.00 Spend)"]
        MockTF["examples/{aws,azure,gcp}-reference-module\nTerraform mock_provider + .tftest.hcl"]
        SecSEC02["SEC-02 Gate\nBlocks enable-*-auth: true on pull_request"]
    end

    subgraph LiveOps["Live Cloud Boundary (External Account Setup Required)"]
        CloudAPIs["Real AWS STS / Azure Entra / GCP STS\n& Remote State Buckets"]
    end

    ConsumerCfg -->|aws| AWS
    ConsumerCfg -->|azure| Azure
    ConsumerCfg -->|gcp| GCP
    AWS & Azure & GCP --> OfflineSim
    AWS & Azure & GCP -.->|"Authenticated deploy only"| LiveOps
```

---

## 4. Security and Infrastructure Approval Lifecycle

Traces every cryptographic, policy, secret-defense, blast-radius, replay-ledger, and single-host locking gate between plan synthesis and protected apply execution.

```mermaid
flowchart TD
    Source["Consumer Terraform Changes"] --> SecretScan["Secret Defense Gate\ninfraflow/scanner.py & scripts/scan-secrets.py\n(--strict masks & blocks credentials)"]
    SecretScan -->|"Clean"| SpecPlan["Speculative Plan Synthesis\n(-lock=false, mock_provider or target backend)"]
    SecretScan -->|"Credential found"| Halt1["FAIL CLOSED (Exit 1/2)"]

    SpecPlan --> OPAGate["OPA / Conftest Gate (213 Unit Tests)\nProvider policies + common/plan.rego\n+ common/critical_resources.rego"]
    SpecPlan --> BlastRadius["Blast-Radius Analyzer\nscripts/assess-destruction.py\n(Requires signed infraflow-destruction-confirmation-v1)"]

    OPAGate & BlastRadius -->|"Violations / unapproved deletion"| Halt1
    OPAGate & BlastRadius -->|"Authorized"| Attest["Plan Provenance Attestation\nscripts/verify-plan-integrity.py\n(Canonical JSON digest + Ed25519 DSSE envelope)"]

    Attest --> Envelope["Envelope Encryption\nscripts/kms-envelope.py\n(AES-256-GCM + Ephemeral/KMS DEK wrapping)"]
    Envelope --> Replay["Plan Lifecycle & Lock Gate\nscripts/verify-plan-lifecycle.py + infraflow/locking.py\n(ACID SQLite replay ledger + LocalFSDriver flock + monotonic HWM token)"]

    Replay -->|"Replayed, stale fencing token, expired TTL, or LOCK_HELD"| Halt2["ABORT EXECUTION\n(STALE_FENCING_TOKEN / LOCK_HELD / INTERRUPTED)"]
    Replay -->|"Unique run ID + valid fencing token"| ApplyPhase["Protected Apply Stage\nAtomic consume & execute within lock lease"]
    ApplyPhase -.->|"Single-host boundary note:\nLocalFSDriver & SQLite are local to one host/runner"| Boundary["Single-Host State Scope"]
```

---

## 5. Multi-Repository Consumer Fleet Upgrade and Rollback Lifecycle

Shows how InfraFlow coordinates platform SHA upgrades across independent consumer repositories with uniform layout discovery, Canary isolation, fail-closed completeness, and rollback.

```mermaid
flowchart TD
    Manifest["config/fleet-manifest.yaml\ncandidate_sha: 77484547...\nknown_good_rollback_sha: be51718f..."]
    RootSelect["infraflow/environment.py: resolve_fleet_selection()\nExplicit --fleet-root / INFRAFLOW_FLEET_ROOT is authoritative"]

    Manifest --> RootSelect
    RootSelect -->|"Mixed layouts or missing consumers"| FailIncomplete["FAIL CLOSED (Exit 1 across\naudit, upgrade, campaign, dashboard, maturity)"]
    RootSelect -->|"Uniform complete fleet\n(repository | consumer_id | workload)"| Stage1["Stage 1: Canary Rollout\ninfraflow-consumer-networking (AWS)"]

    Stage1 -->|"Governance + Drift + Compliance >= 90%"| Stage2["Stage 2: Progressive Rollout\ninfraflow-consumer-application (Azure)\ninfraflow-consumer-data-platform (GCP)"]
    Stage1 -->|"Canary gate failure"| Rollback["Transactional Rollback (--rollback)\nRestore rollback_sha across config & workflows"]

    Stage2 -->|"All gates verified"| FleetDone["Fleet Status: fleet-verified / COMPLETED\nDashboard (JSON/MD/HTML) + Signed SHA-256 Maturity Report"]
    Stage2 -->|"Progressive drift or threshold breach"| Rollback
```

---

## 6. Platform Package and Modular Python Architecture (Phase 7 DAG)

Documents the clean acyclic decomposition of `infraflow/` achieved in Phase 7 alongside preserved cohesive security engines and script integration.

```mermaid
flowchart BT
    subgraph LeafModules["Level 0: Zero-Internal-Dependency Leaf Modules"]
        Const["infraflow/constants.py\nPLATFORM_VERSION · EXIT_OK/ERROR/SECURITY"]
        Sanit["infraflow/sanitization.py\nSecretSanitizer · PathValidator · SecurityValidationError"]
        Term["infraflow/terminal.py\nColor (NO_COLOR / TTY aware)"]
        Pol["infraflow/policy_enhancer.py\nPolicyViolation · PolicyErrorEnhancer"]
    end

    subgraph ResourcesLayer["Packaged Runtime Assets"]
        Res["infraflow/resources/\nscripts/ · policies/ · templates/ · fleet-manifest.yaml"]
    end

    subgraph CoreEngines["Domain & Environment Modules"]
        Env["infraflow/environment.py\nPortable root/binary discovery & uniform fleet selection"]
        Doc["infraflow/doctor.py\nPlatformDoctor (12 diagnostic checks)"]
        Lock["infraflow/locking.py\nLocalFSDriver · MockDistributedDriver · LockManager\n(Cohesive single-domain concurrency module)"]
        Scaff["infraflow/scaffold.py\nConsumerScaffolder"]
        Reg["infraflow/registrar.py\nConsumerRegistrar"]
        Scan["infraflow/scanner.py\nSecretScanner"]
    end

    subgraph OrchestrationFacade["Command Handlers & Public Facade"]
        Cmd["infraflow/commands.py\nCLIHandlers (doctor, validate, drift, upgrade, init, register, lock)"]
        Facade["infraflow/cli.py\nCanonical public facade, __all__ (53 exports), build_parser(), main()"]
        Wrapper["scripts/infraflow-cli.py\nThin standalone wrapper"]
    end

    Res --> Env --> Doc
    Const & Sanit & Term & Pol --> Cmd
    Doc & Lock & Scaff & Reg & Scan & Res --> Cmd
    LeafModules & CoreEngines & Cmd --> Facade
    Facade --> Wrapper
```

---

## Diagram Maintenance Guidelines

- **Keep Reality Synchronized**: Update diagrams in this file whenever workflow names, Python modules in `infraflow/`, fleet manifest roles, or security gates change.
- **GitHub Compatibility**: Avoid raw HTML tags inside Mermaid node labels, quote labels containing parentheses or punctuation, and validate diagrams via GitHub PR Markdown previews.
- **Cross-References**: Detailed textual specifications live in [`ARCHITECTURE.md`](ARCHITECTURE.md), [`PHASE7-MODULARIZATION-AND-PORTABILITY.md`](PHASE7-MODULARIZATION-AND-PORTABILITY.md), [`ADAPTERS.md`](ADAPTERS.md), [`G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md`](G10-DISTRIBUTED-LOCKING-ARCHITECTURE.md), and [`../security/security-architecture.md`](../security/security-architecture.md).
