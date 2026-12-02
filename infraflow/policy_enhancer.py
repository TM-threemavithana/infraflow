"""OPA and Conftest policy violation models and diagnostic enrichment."""

import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class PolicyViolation:
    """Structured representation of an OPA/Conftest policy violation."""

    policy_id: str
    namespace: str
    severity: str
    message: str
    resource: str
    file_path: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    remediation: str = ""
    doc_link: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Serializes this violation into a plain dictionary."""
        return asdict(self)


class PolicyErrorEnhancer:
    """Parses raw OPA / Conftest output into structured, actionable diagnostics."""

    RULE_KNOWLEDGE_BASE = {
        # Azure rules
        "azurerm_storage_account name": {
            "policy_id": "AZURE-SEC-NAME-001",
            "severity": "MEDIUM",
            "remediation": "Storage account names must be between 3 and 24 lowercase alphanumeric characters.",
            "doc_link": "docs/architecture/G07-AZURE-ADAPTER-ARCHITECTURE.md",
        },
        "min_tls_version": {
            "policy_id": "AZURE-SEC-TLS-001",
            "severity": "HIGH",
            "remediation": "Configure min_tls_version = 'TLS1_2' on azurerm_storage_account.",
            "doc_link": "docs/architecture/G07-AZURE-ADAPTER-ARCHITECTURE.md",
        },
        "allow_nested_items_to_be_public": {
            "policy_id": "AZURE-SEC-PUB-001",
            "severity": "CRITICAL",
            "remediation": "Set allow_nested_items_to_be_public = false to prevent anonymous blob exposure.",
            "doc_link": "docs/architecture/G07-AZURE-ADAPTER-ARCHITECTURE.md",
        },
        "public_network_access_enabled": {
            "policy_id": "AZURE-SEC-NET-001",
            "severity": "HIGH",
            "remediation": "Set public_network_access_enabled = false and configure private endpoints or subnet ACLs.",
            "doc_link": "docs/architecture/G07-AZURE-ADAPTER-ARCHITECTURE.md",
        },
        "token.actions.githubusercontent.com": {
            "policy_id": "SEC-OIDC-ISSUER-001",
            "severity": "CRITICAL",
            "remediation": "Federated credential issuer must strictly match 'https://token.actions.githubusercontent.com'.",
            "doc_link": "docs/security/SECURITY-ARCHITECTURE.md",
        },
        "api://AzureADTokenExchange": {
            "policy_id": "AZURE-OIDC-AUD-001",
            "severity": "CRITICAL",
            "remediation": "Audience must be strictly configured to ['api://AzureADTokenExchange'].",
            "doc_link": "docs/architecture/G07-AZURE-ADAPTER-ARCHITECTURE.md",
        },
        "wildcard": {
            "policy_id": "SEC-OIDC-WILDCARD-001",
            "severity": "CRITICAL",
            "remediation": "Remove broad wildcard trust bindings; restrict subject claims to specific repository and branch.",
            "doc_link": "docs/security/SECURITY-ARCHITECTURE.md",
        },
        # AWS rules
        "public ACL": {
            "policy_id": "AWS-SEC-S3-ACL-001",
            "severity": "CRITICAL",
            "remediation": "S3 buckets must not use public ACLs ('public-read', 'public-read-write', 'website'). Use private ACLs and IAM policies.",
            "doc_link": "docs/architecture/ARCHITECTURE.md",
        },
        "block_public_acls": {
            "policy_id": "AWS-SEC-S3-PAB-001",
            "severity": "CRITICAL",
            "remediation": "aws_s3_bucket_public_access_block must explicitly set all 4 protection flags to true.",
            "doc_link": "docs/architecture/ARCHITECTURE.md",
        },
        # GCP rules
        "Uniform Bucket-Level Access": {
            "policy_id": "GCP-SEC-GCS-UBLA-001",
            "severity": "HIGH",
            "remediation": "Set uniform_bucket_level_access = true to enforce uniform IAM permissions (CIS GCP 5.2).",
            "doc_link": "docs/architecture/G07-GCP-ADAPTER-ARCHITECTURE.md",
        },
        "Public Access Prevention": {
            "policy_id": "GCP-SEC-GCS-PAP-001",
            "severity": "CRITICAL",
            "remediation": "Configure public_access_prevention = 'enforced' on google_storage_bucket (CIS GCP 5.1).",
            "doc_link": "docs/architecture/G07-GCP-ADAPTER-ARCHITECTURE.md",
        },
        "Versioning Required": {
            "policy_id": "GCP-SEC-GCS-VER-001",
            "severity": "HIGH",
            "remediation": "Enable object versioning: versioning { enabled = true } on state storage buckets.",
            "doc_link": "docs/architecture/G07-GCP-ADAPTER-ARCHITECTURE.md",
        },
        # Common rules
        "missing mandatory 'tags' block": {
            "policy_id": "COMMON-TAG-001",
            "severity": "MEDIUM",
            "remediation": "Add required 'tags' block with Environment, Project, and ManagedBy attributes.",
            "doc_link": "policies/common/tags.rego",
        },
        "missing mandatory 'labels' block": {
            "policy_id": "COMMON-LABEL-001",
            "severity": "MEDIUM",
            "remediation": "Add required 'labels' block with environment, project, and managed_by attributes.",
            "doc_link": "policies/common/tags.rego",
        },
        "Environment tag": {
            "policy_id": "COMMON-TAG-ENV-001",
            "severity": "MEDIUM",
            "remediation": "Ensure 'Environment' tag is present and set to one of: 'dev', 'staging', 'prod', 'test'.",
            "doc_link": "policies/common/tags.rego",
        },
        # Governance rules
        "Missing mandatory": {
            "policy_id": "GOV-CONTRACT-001",
            "severity": "CRITICAL",
            "remediation": "Ensure all required fields are provided in infraflow.config.yaml according to v1.0 schema.",
            "doc_link": "docs/governance/CONSUMER-ONBOARDING-GUIDE.md",
        },
        "Commit SHA": {
            "policy_id": "GOV-SHA-PIN-001",
            "severity": "CRITICAL",
            "remediation": "Pin all platform reusable workflows to immutable 40-character hexadecimal commit SHAs.",
            "doc_link": "docs/governance/CONSUMER-ONBOARDING-GUIDE.md",
        },
    }

    @classmethod
    def enhance_violation(cls, raw_msg: str, namespace: str, file_path: Optional[str] = None) -> PolicyViolation:
        """Maps a raw policy failure message to a structured PolicyViolation with remediation and source line."""
        res_match = re.search(r"Resource '([^']+)'", raw_msg)
        if not res_match:
            res_match = re.search(r"\b((?:aws|azurerm|google)_[a-zA-Z0-9_]+\.[a-zA-Z0-9_\-]+)\b", raw_msg)

        resource_name = res_match.group(1) if res_match else "unknown"

        matched_entry = None
        for key, entry in cls.RULE_KNOWLEDGE_BASE.items():
            if key.lower() in raw_msg.lower():
                matched_entry = entry
                break

        if matched_entry:
            policy_id = matched_entry["policy_id"]
            severity = matched_entry["severity"]
            remediation = matched_entry["remediation"]
            doc_link = matched_entry["doc_link"]
        else:
            ns_prefix = namespace.upper().replace(".", "-") if namespace else "OPA"
            policy_id = f"{ns_prefix}-POLICY-ERR"
            severity = "HIGH" if "deny" in raw_msg.lower() or "error" in raw_msg.lower() else "MEDIUM"
            remediation = f"Verify configuration against policy requirements in namespace '{namespace}'."
            doc_link = "policies/"

        line_num = None
        col_num = None
        if file_path and os.path.isfile(file_path):
            try:
                content = Path(file_path).read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                target_str = resource_name
                if "." in resource_name:
                    rtype, rname = resource_name.split(".", 1)
                    search_pat = re.compile(rf'resource\s+"{re.escape(rtype)}"\s+"{re.escape(rname)}"')
                    for idx, line_text in enumerate(lines, 1):
                        if search_pat.search(line_text):
                            line_num = idx
                            break

                if line_num is None:
                    for idx, line_text in enumerate(lines, 1):
                        if target_str in line_text:
                            line_num = idx
                            break
            except Exception:
                pass

        return PolicyViolation(
            policy_id=policy_id,
            namespace=namespace,
            severity=severity,
            message=raw_msg,
            resource=resource_name,
            file_path=file_path,
            line=line_num,
            column=col_num,
            remediation=remediation,
            doc_link=doc_link,
        )

    @classmethod
    def parse_conftest_json(cls, conftest_json_str: str, default_file: Optional[str] = None) -> List[PolicyViolation]:
        """Parses Conftest JSON output into enriched PolicyViolation instances."""
        violations: List[PolicyViolation] = []
        try:
            data = json.loads(conftest_json_str)
            if not isinstance(data, list):
                return violations

            for entry in data:
                filename = entry.get("filename", default_file)
                namespace = entry.get("namespace", "main")
                failures = entry.get("failures", [])
                for fail in failures:
                    msg = fail.get("msg", "") if isinstance(fail, dict) else str(fail)
                    if msg:
                        violations.append(cls.enhance_violation(msg, namespace=namespace, file_path=filename))
        except Exception:
            pass
        return violations

    @classmethod
    def parse_conftest_stdout(cls, stdout_text: str, default_file: Optional[str] = None) -> List[PolicyViolation]:
        """Parses plain-text Conftest failure output as a fallback when JSON parsing yields none."""
        violations: List[PolicyViolation] = []
        for line in stdout_text.splitlines():
            line = line.strip()
            match = re.match(r"^FAIL\s+-\s+([^\s]+)\s+-\s+([^\s]+)\s+-\s+(.+)$", line)
            if match:
                fpath, ns, msg = match.group(1), match.group(2), match.group(3)
                violations.append(cls.enhance_violation(msg, namespace=ns, file_path=fpath))
            elif line.startswith("FAIL -"):
                parts = line.split(" - ", 3)
                if len(parts) >= 4:
                    violations.append(cls.enhance_violation(parts[3], namespace=parts[2], file_path=parts[1]))
        return violations
