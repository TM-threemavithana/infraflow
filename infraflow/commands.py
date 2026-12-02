"""Subcommand handlers for doctor, validate, drift, upgrade, init, register, and lock."""

import argparse
import json
import os
import subprocess
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from infraflow.constants import EXIT_ERROR, EXIT_OK, EXIT_SECURITY, PLATFORM_VERSION
from infraflow.doctor import PlatformDoctor
from infraflow.environment import (
    find_binary as _default_find_binary,
    get_environment_with_local_bin as _default_get_env,
    get_policies_dir as _default_get_policies_dir,
    get_repo_root as _default_get_repo_root,
    load_script_module as _default_load_script_module,
    resolve_consumer_directory,
    resolve_facade_attr,
    resolve_fleet_selection,
)
from infraflow.locking import (
    LocalFSDriver,
    LockError,
    ResourceIdentityError,
    SecurityViolationError,
)
from infraflow.policy_enhancer import PolicyErrorEnhancer
from infraflow.registrar import (
    ConsumerRegistrar,
    RegistrationError,
    RegistrationSecurityError,
)
from infraflow.resources import (
    get_default_lock_dir,
    get_manifest_path as res_get_manifest_path,
    get_source_repo_root,
    is_source_checkout,
)
from infraflow.sanitization import PathValidator, SecretSanitizer, SecurityValidationError
from infraflow.scaffold import ConsumerScaffolder, ScaffoldingError, ScaffoldingSecurityError
from infraflow.terminal import Color


class CLIHandlers:
    """Implements command dispatch for doctor, validate, drift, upgrade, init, register, and lock."""

    @staticmethod
    def handle_doctor(args: argparse.Namespace) -> int:
        """Runs the 12-dimension diagnostics engine and renders JSON or human-readable output."""
        doctor_cls = resolve_facade_attr("PlatformDoctor", PlatformDoctor)
        get_repo_root_fn = resolve_facade_attr("get_repo_root", _default_get_repo_root)
        doctor = doctor_cls(
            None if not is_source_checkout() and "INFRAFLOW_REPO_ROOT" not in os.environ else get_repo_root_fn()
        )
        checks = doctor.run_all_checks()

        pass_count = sum(1 for c in checks if c.status == "PASS")
        warn_count = sum(1 for c in checks if c.status == "WARNING")
        fail_count = sum(1 for c in checks if c.status == "FAIL")

        overall_status = "HEALTHY" if fail_count == 0 and (warn_count == 0 or not args.strict) else "UNHEALTHY"

        if args.json:
            payload = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "platform_version": PLATFORM_VERSION,
                "overall_status": overall_status,
                "strict_mode": args.strict,
                "summary": {
                    "total": len(checks),
                    "passed": pass_count,
                    "warnings": warn_count,
                    "failed": fail_count,
                },
                "checks": [asdict(c) for c in checks],
            }
            print(json.dumps(SecretSanitizer.sanitize_obj(payload), indent=2))
        else:
            print("==============================================================================")
            print(f" InfraFlow Platform Diagnostic Engine (v{PLATFORM_VERSION})")
            print("==============================================================================")
            for c in checks:
                if c.status == "PASS":
                    icon = Color.green("✔ PASS")
                elif c.status == "WARNING":
                    icon = Color.yellow("⚠ WARN")
                else:
                    icon = Color.red("✖ FAIL")

                print(f"[{icon}] {Color.bold(c.name)}")
                print(f"       Details: {c.details}")
                if c.path and args.verbose:
                    print(f"       Path:    {c.path}")
                if c.remediation and c.status != "PASS":
                    print(f"       Advice:  {Color.cyan(c.remediation)}")

            print("==============================================================================")
            status_text = Color.green("HEALTHY") if overall_status == "HEALTHY" else Color.red("UNHEALTHY")
            print(
                f"Summary: {Color.bold(str(pass_count))} passed, {Color.bold(str(warn_count))} warning(s), "
                f"{Color.bold(str(fail_count))} failure(s) — Overall: {status_text}"
            )
            print("==============================================================================")

        if fail_count > 0:
            return EXIT_ERROR
        if warn_count > 0 and args.strict:
            return EXIT_ERROR
        return EXIT_OK

    @staticmethod
    def handle_validate(args: argparse.Namespace) -> int:
        """Validates consumer configuration, fleet manifest, or evaluates OPA policy."""
        load_script_fn = resolve_facade_attr("load_script_module", _default_load_script_module)
        get_repo_root_fn = resolve_facade_attr("get_repo_root", _default_get_repo_root)
        get_policies_dir_fn = resolve_facade_attr("get_policies_dir", _default_get_policies_dir)
        find_binary_fn = resolve_facade_attr("find_binary", _default_find_binary)
        get_env_fn = resolve_facade_attr("get_environment_with_local_bin", _default_get_env)

        # 1. Consumer config validation
        if args.config:
            config_path = PathValidator.validate_file(args.config)
            repo_dir = PathValidator.validate_directory(args.repo_dir) if args.repo_dir else config_path.parent

            val_mod = load_script_fn("validate_consumer", "validate-consumer.py")
            result = val_mod.ValidationResult()

            config_data, err = val_mod.load_config_file(config_path)
            if err:
                result.record_fail("Configuration Loading", err)
            else:
                val_mod.validate_consumer_config(config_data, result)
                val_mod.validate_consumer_filesystem(config_data, repo_dir, result)

            if args.export_governance_payload and config_data:
                out_path = PathValidator.validate_file(args.export_governance_payload, must_exist=False)
                payload = val_mod.generate_governance_payload(config_data, repo_dir)
                out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

            if args.json:
                payload = {
                    "valid": result.is_valid,
                    "target": str(config_path),
                    "passes": result.passes,
                    "errors": result.errors,
                    "warnings": result.warnings,
                    "summary": {
                        "total": len(result.passes) + len(result.errors),
                        "passed": len(result.passes),
                        "failed": len(result.errors),
                        "warnings": len(result.warnings),
                    },
                }
                print(json.dumps(SecretSanitizer.sanitize_obj(payload), indent=2))
            else:
                result.print_report(quiet=args.quiet)

            return EXIT_OK if result.is_valid else EXIT_ERROR

        # 2. Fleet manifest validation
        if args.manifest is not None:
            if str(args.manifest) == "__DEFAULT__":
                try:
                    manifest_path = res_get_manifest_path()
                except Exception:
                    repo_root = get_repo_root_fn()
                    manifest_path = repo_root / "config" / "fleet-manifest.yaml"
                    if not manifest_path.is_file() and (repo_root / "fleet-manifest.yaml").is_file():
                        manifest_path = repo_root / "fleet-manifest.yaml"
            else:
                manifest_path = PathValidator.validate_file(args.manifest)
            plan_mod = load_script_fn("plan_fleet_upgrade", "plan-fleet-upgrade.py")
            try:
                manifest_data = plan_mod.load_manifest(manifest_path)
                consumers = manifest_data.get("consumers", [])
                platform_info = manifest_data.get("platform", {})
                cand_sha = manifest_data.get("candidate_sha") or platform_info.get("candidate_sha")
                roll_sha = manifest_data.get("rollback_sha") or platform_info.get("known_good_rollback_sha")
                if args.json:
                    payload = {
                        "valid": True,
                        "target": str(manifest_path),
                        "consumer_count": len(consumers),
                        "candidate_sha": cand_sha,
                        "rollback_sha": roll_sha,
                    }
                    print(json.dumps(SecretSanitizer.sanitize_obj(payload), indent=2))
                else:
                    print("==============================================================================")
                    print(f"✔ Fleet Manifest Valid: {manifest_path}")
                    print(f"  • Candidate SHA: {cand_sha}")
                    print(f"  • Rollback SHA:  {roll_sha}")
                    print(f"  • Registered Consumers: {len(consumers)}")
                    print("==============================================================================")
                return EXIT_OK
            except Exception as e:
                if args.json:
                    print(json.dumps({"valid": False, "target": str(manifest_path), "error": str(e)}, indent=2))
                else:
                    print(f"✖ Fleet Manifest Validation Error: {e}", file=sys.stderr)
                return EXIT_ERROR

        # 3. Policy evaluation against an input file
        if args.input_file or args.policy_file:
            input_path = PathValidator.validate_file(args.input_file) if args.input_file else None
            policy_target = Path(args.policy_file) if args.policy_file else get_policies_dir_fn()

            conftest_bin = find_binary_fn("conftest")
            if not conftest_bin:
                print("✖ Conftest binary not found. Cannot evaluate OPA policies.", file=sys.stderr)
                return EXIT_ERROR

            cmd = [conftest_bin, "test"]
            if args.namespace:
                cmd.extend(["--namespace", args.namespace])
            else:
                cmd.append("--all-namespaces")

            cmd.extend(["--policy", str(policy_target), "-o", "json"])
            if input_path:
                cmd.append(str(input_path))

            res = subprocess.run(cmd, capture_output=True, text=True, env=get_env_fn(), check=False)
            violations = PolicyErrorEnhancer.parse_conftest_json(
                res.stdout, default_file=str(input_path) if input_path else None
            )

            if not violations and res.returncode != 0:
                violations = PolicyErrorEnhancer.parse_conftest_stdout(
                    res.stderr + "\n" + res.stdout, default_file=str(input_path) if input_path else None
                )

            is_valid = len(violations) == 0 and res.returncode == 0

            if args.json:
                payload = {
                    "valid": is_valid,
                    "target_input": str(input_path) if input_path else "all",
                    "policy_target": str(policy_target),
                    "violations_count": len(violations),
                    "violations": [v.to_dict() for v in violations],
                }
                print(json.dumps(SecretSanitizer.sanitize_obj(payload), indent=2))
            else:
                if is_valid:
                    print("==============================================================================")
                    print("✔ Policy Evaluation Passed: All policies verified cleanly.")
                    print("==============================================================================")
                else:
                    print("==============================================================================")
                    print(f"✖ Policy Evaluation Failed: {len(violations)} violation(s) detected.")
                    print("==============================================================================")
                    for idx, v in enumerate(violations, 1):
                        sev_color = Color.red(v.severity) if v.severity in ("CRITICAL", "HIGH") else Color.yellow(v.severity)
                        print(f"[{idx}] {Color.bold(v.policy_id)} ({sev_color}) — {v.namespace}")
                        print(f"    Resource:    {Color.cyan(v.resource)}")
                        if v.file_path:
                            loc_str = f"{v.file_path}" + (f":{v.line}" if v.line else "")
                            print(f"    Location:    {loc_str}")
                        print(f"    Description: {v.message}")
                        if v.remediation:
                            print(f"    Remediation: {Color.green(v.remediation)}")
                        if v.doc_link and args.verbose:
                            print(f"    Reference:   {v.doc_link}")
                        print("------------------------------------------------------------------------------")

            return EXIT_OK if is_valid else EXIT_ERROR

        print("✖ Missing validation target. Provide --config, --manifest, or --input-file with --policy-file.", file=sys.stderr)
        return EXIT_ERROR

    @staticmethod
    def handle_drift(args: argparse.Namespace) -> int:
        """Executes continuous state and speculative drift detection simulation."""
        load_script_fn = resolve_facade_attr("load_script_module", _default_load_script_module)
        expected_path = PathValidator.validate_file(args.expected)
        observed_path = PathValidator.validate_file(args.observed)

        drift_mod = load_script_fn("simulate_drift", "simulate-drift.py")

        try:
            expected_data = drift_mod.safe_load_state_file(expected_path)
            observed_data = drift_mod.safe_load_state_file(observed_path)

            if args.provider:
                exp_p = drift_mod.normalize_provider(expected_data.get("provider", ""))
                obs_p = drift_mod.normalize_provider(observed_data.get("provider", ""))
                if exp_p != args.provider or obs_p != args.provider:
                    raise SecurityValidationError(
                        f"Provider flag '--provider {args.provider}' does not match state providers ({exp_p}, {obs_p})"
                    )

            if args.repository:
                if expected_data.get("repository") != args.repository or observed_data.get("repository") != args.repository:
                    raise SecurityValidationError(
                        f"Repository flag '--repository {args.repository}' does not match state repository"
                    )

            if args.workspace:
                if expected_data.get("workspace") != args.workspace or observed_data.get("workspace") != args.workspace:
                    raise SecurityValidationError(
                        f"Workspace flag '--workspace {args.workspace}' does not match state workspace"
                    )

            report = drift_mod.assess_state_drift(
                expected_data,
                observed_data,
                expected_file=expected_path,
                observed_file=observed_path,
            )

            if args.output_json:
                out_j = PathValidator.validate_file(args.output_json, must_exist=False)
                out_j.parent.mkdir(parents=True, exist_ok=True)
                with open(out_j, "w", encoding="utf-8") as f:
                    json.dump(SecretSanitizer.sanitize_obj(report), f, indent=2)
                if not args.json:
                    print(f"JSON drift report written to: {out_j}")

            if args.output_markdown:
                out_m = PathValidator.validate_file(args.output_markdown, must_exist=False)
                out_m.parent.mkdir(parents=True, exist_ok=True)
                md = drift_mod.render_markdown_drift_report(report)
                out_m.write_text(SecretSanitizer.sanitize_text(md), encoding="utf-8")
                if not args.json:
                    print(f"Markdown drift report written to: {out_m}")

            if args.emit_telemetry:
                telem_dest = PathValidator.validate_file(args.telemetry_output or Path("reports/telemetry.jsonl"), must_exist=False)
                telem_dest.parent.mkdir(parents=True, exist_ok=True)
                drift_mod.emit_drift_telemetry(report, output_path=telem_dest)
                if not args.json:
                    print(f"Emitted drift telemetry to: {telem_dest}")

            if args.json:
                print(json.dumps(SecretSanitizer.sanitize_obj(report), indent=2))
            elif not args.output_json and not args.output_markdown:
                summary = report.get("summary", {})
                ctx = report.get("evaluation_context", {})
                verdict = summary.get("verdict", "UNKNOWN")
                drift_count = summary.get("drifted_resources_count", 0)

                v_color = Color.green(verdict) if verdict == "NO_DRIFT" else Color.red(verdict)
                print("==============================================================================")
                print(f" InfraFlow Drift Detection Report — Verdict: {v_color}")
                print("==============================================================================")
                print(f"  • Provider:               {ctx.get('provider')}")
                print(f"  • Workspace:              {ctx.get('workspace')}")
                print(f"  • Repository:             {ctx.get('repository')}")
                print(f"  • Total Resources:        {summary.get('total_resources_evaluated', 0)}")
                print(f"  • Drifted Resources:      {drift_count}")
                print(f"  • Security Critical Drift:{summary.get('security_critical_drift', False)}")
                print("==============================================================================")
                if drift_count > 0:
                    for d in report.get("drift_items", []):
                        d_cat = Color.yellow(d.get("drift_category", ""))
                        sev = d.get("severity", "MEDIUM")
                        sev_color = Color.red(sev) if sev in ("CRITICAL", "HIGH") else Color.yellow(sev)
                        print(f"  ✖ [{d_cat}] {d.get('resource_type')}.{d.get('resource_id')} ({sev_color})")
                        for diff in d.get("attribute_diffs", []):
                            print(f"      - {diff.get('attribute_path')}: expected={diff.get('expected_value')}, observed={diff.get('observed_value')}")
                        if d.get("remediation_hint"):
                            print(f"      Advice: {Color.cyan(d.get('remediation_hint'))}")
                    print("==============================================================================")

            if args.enforce_zero_drift and report.get("summary", {}).get("verdict") != "NO_DRIFT":
                print(f"\n[FAIL] Drift gate failed: {report['summary']['drifted_resources_count']} drifted resources detected.", file=sys.stderr)
                return EXIT_ERROR

            return EXIT_OK

        except SecurityValidationError as sve:
            print(f"[SECURITY ERROR] {sve}", file=sys.stderr)
            return EXIT_SECURITY
        except Exception as e:
            print(f"[ERROR] Drift detection failed: {e}", file=sys.stderr)
            return EXIT_ERROR

    @staticmethod
    def handle_upgrade(args: argparse.Namespace) -> int:
        """Plans or orchestrates fleet upgrade campaigns and rollbacks."""
        get_repo_root_fn = resolve_facade_attr("get_repo_root", _default_get_repo_root)
        load_script_fn = resolve_facade_attr("load_script_module", _default_load_script_module)
        repo_root = get_repo_root_fn()

        if args.campaign_file or args.create_campaign or args.execute_stage:
            camp_mod = load_script_fn("orchestrate_campaign", "orchestrate-campaign.py")

            if args.create_campaign:
                manifest_candidate = args.manifest
                if not manifest_candidate or str(manifest_candidate) == "__DEFAULT__":
                    try:
                        manifest_candidate = res_get_manifest_path()
                    except Exception:
                        manifest_candidate = repo_root / "config" / "fleet-manifest.yaml"
                manifest_path = PathValidator.validate_file(manifest_candidate)
                target_sha = getattr(args, "candidate_sha", None)
                if not target_sha:
                    plan_mod = load_script_fn("plan_fleet_upgrade", "plan-fleet-upgrade.py")
                    target_sha = plan_mod.load_manifest(manifest_path).get("platform", {}).get("candidate_sha", "")
                camp_file = PathValidator.validate_file(args.campaign_file or Path("campaigns/campaign-latest.json"), must_exist=False)
                campaign = camp_mod.create_campaign(
                    manifest_path=manifest_path,
                    target_sha=target_sha,
                    created_by=args.created_by or "infraflow-cli",
                )
                camp_mod.save_campaign(campaign, camp_file)
                if args.json:
                    print(json.dumps(SecretSanitizer.sanitize_obj(campaign), indent=2))
                else:
                    print(f"✔ Upgrade Campaign Created: {camp_file} (Status: {campaign.get('status')})")
                return EXIT_OK

            if args.execute_stage:
                camp_file = PathValidator.validate_file(args.campaign_file)
                campaign = camp_mod.load_campaign(camp_file)
                success, logs = camp_mod.execute_stage(
                    campaign=campaign,
                    stage_name=args.execute_stage,
                    fleet_root=Path(args.fleet_root) if args.fleet_root else None,
                    platform_dir=Path(args.platform_dir) if args.platform_dir else repo_root,
                    dry_run=args.dry_run,
                )
                if not args.dry_run:
                    camp_mod.save_campaign(campaign, camp_file)

                if args.json:
                    print(json.dumps(SecretSanitizer.sanitize_obj(campaign), indent=2))
                else:
                    print("\n".join(logs))
                return EXIT_OK if success else EXIT_ERROR

        plan_mod = load_script_fn("plan_fleet_upgrade", "plan-fleet-upgrade.py")

        manifest_candidate = args.manifest
        if not manifest_candidate or str(manifest_candidate) == "__DEFAULT__":
            try:
                manifest_candidate = res_get_manifest_path()
            except Exception:
                manifest_candidate = repo_root / "config" / "fleet-manifest.yaml"
                if not manifest_candidate.is_file() and (repo_root / "fleet-manifest.yaml").is_file():
                    manifest_candidate = repo_root / "fleet-manifest.yaml"

        manifest_path = PathValidator.validate_file(manifest_candidate)
        manifest_data = plan_mod.load_manifest(manifest_path)
        platform_dir = Path(args.platform_dir) if args.platform_dir else repo_root
        consumers_list = manifest_data.get("consumers", [])
        selection = resolve_fleet_selection(
            platform_dir=platform_dir,
            explicit_fleet_root=Path(args.fleet_root) if args.fleet_root else None,
            consumers=consumers_list,
        )

        fleet_reports: List[Dict[str, Any]] = []
        missing_consumers: List[str] = []
        for c in consumers_list:
            cid = c.get("consumer_id")
            consumer_repo_path = resolve_consumer_directory(selection, c)
            if consumer_repo_path and consumer_repo_path.is_dir():
                fleet_reports.append(plan_mod.inspect_consumer_repo(consumer_repo_path, c))
            else:
                missing_consumers.append(cid)

        if args.apply or args.rollback:
            if selection.source in ("explicit_arg", "env", "siblings_partial") and (not selection.is_complete or missing_consumers):
                msg = (
                    f"Incomplete fleet under authoritative {selection.source} root '{selection.root}' "
                    f"(layout={selection.layout}): missing consumer(s): {', '.join(missing_consumers)}"
                )
                if args.json:
                    payload = {
                        "success": False,
                        "actions": [msg],
                        "fleet_source": selection.source,
                        "fleet_layout": selection.layout,
                        "missing_consumers": missing_consumers,
                    }
                    print(json.dumps(SecretSanitizer.sanitize_obj(payload), indent=2))
                else:
                    print(f"[FAIL] {msg}", file=sys.stderr)
                return EXIT_ERROR

            target_stage = args.stage
            target_consumer = args.consumer
            is_rollback = args.rollback
            applied_actions: List[str] = []
            all_ok = True

            for c in consumers_list:
                cid = c.get("consumer_id")
                if target_consumer and cid != target_consumer:
                    continue

                role = c.get("upgrade_role", "progressive")
                if target_stage == "canary" and role != "canary":
                    continue
                if target_stage == "progressive" and role != "progressive":
                    continue

                repo_name = c["repository"].split("/")[-1]
                repo_path = resolve_consumer_directory(selection, c)
                target_sha = c["rollback_sha"] if is_rollback else c["target_sha"]

                if not repo_path or not repo_path.is_dir():
                    expected_path = selection.root / repo_name
                    applied_actions.append(f"[{cid}] Failed: local consumer repo '{expected_path}' not found")
                    all_ok = False
                    continue

                ok, logs = plan_mod.apply_consumer_upgrade(repo_path, target_sha, is_rollback=is_rollback)
                if not ok:
                    all_ok = False
                applied_actions.extend([f"[{cid}] {log}" for log in logs])

            if args.json:
                payload = {"success": all_ok, "actions": applied_actions}
                print(json.dumps(SecretSanitizer.sanitize_obj(payload), indent=2))
            else:
                action_name = "ROLLBACK" if is_rollback else "UPGRADE"
                print("==============================================================================")
                print(f" InfraFlow Fleet {action_name} Execution Summary")
                print("==============================================================================")
                for act in applied_actions:
                    print(f"  • {act}")
                print(f"Execution Result: {'SUCCESS' if all_ok else 'FAILED'}")
                print("==============================================================================")
            return EXIT_OK if all_ok else EXIT_ERROR

        plan = plan_mod.generate_upgrade_plan(manifest_data, fleet_reports)
        if selection.source in ("explicit_arg", "env", "siblings_partial") and (not selection.is_complete or missing_consumers):
            msg = (
                f"Incomplete fleet under authoritative {selection.source} root '{selection.root}' "
                f"(layout={selection.layout}): missing consumer(s): {', '.join(missing_consumers)}"
            )
            if args.json:
                plan["fleet_source"] = selection.source
                plan["fleet_layout"] = selection.layout
                plan["missing_consumers"] = missing_consumers
                plan["error"] = msg
                print(json.dumps(SecretSanitizer.sanitize_obj(plan), indent=2))
            else:
                print(f"[FAIL] {msg}", file=sys.stderr)
            return EXIT_ERROR

        if args.json:
            print(json.dumps(SecretSanitizer.sanitize_obj(plan), indent=2))
        else:
            print("==============================================================================")
            print(" InfraFlow Fleet Upgrade Plan (Dry-Run)")
            print("==============================================================================")
            print(f"Target Candidate SHA: {plan.get('candidate_sha')}")
            print(f"Rollback Reference:   {plan.get('rollback_sha')}")
            print("------------------------------------------------------------------------------")
            print("Stage 1 — Canary Rollout:")
            for item in plan.get("staged_rollout", {}).get("canary", []):
                act = "UPGRADE" if item.get("upgrade_needed") else "ALIGNED"
                print(f"  • [{act}] {item.get('consumer_id')} ({item.get('adapter')}): {item.get('current_sha', '')[:8]} -> {item.get('target_sha', '')[:8]}")
            print("Stage 2 — Progressive Rollout (Pending Canary Verification):")
            for item in plan.get("staged_rollout", {}).get("progressive", []):
                act = "UPGRADE" if item.get("upgrade_needed") else "ALIGNED"
                print(f"  • [{act}] {item.get('consumer_id')} ({item.get('adapter')}): {item.get('current_sha', '')[:8]} -> {item.get('target_sha', '')[:8]}")
            print("==============================================================================")
            print(f"Total Actions Required: {len(plan.get('actions_required', []))}")
            print("==============================================================================")
        return EXIT_OK

    @staticmethod
    def handle_init(args: argparse.Namespace) -> int:
        """Scaffolds a new self-service consumer infrastructure repository (G10.2)."""
        consumer_id = args.consumer_id
        adapter = args.adapter
        environment = args.environment
        workload_type = args.workload_type
        team = args.team
        output_dir = args.output_dir

        is_interactive = getattr(args, "interactive", False) or (not consumer_id and sys.stdin.isatty())
        if is_interactive:
            print("==============================================================================")
            print(" InfraFlow Consumer Repository Onboarding & Scaffolding Wizard")
            print("==============================================================================")
            if not consumer_id:
                default_id = "consumer-app"
                inp = input(f"Enter consumer identifier [{default_id}]: ").strip()
                consumer_id = inp or default_id

            if not adapter:
                print("\nSupported Cloud Adapters:")
                print("  1. aws              — Amazon Web Services (reusable-tf-aws.yml)")
                print("  2. azure            — Microsoft Azure (reusable-tf-azure.yml)")
                print("  3. gcp              — Google Cloud Platform (reusable-tf-gcp.yml)")
                print("  4. provider-neutral — Generic validation (reusable-tf-validate.yml)")
                sel = input("Select adapter (1-4 or name) [4]: ").strip().lower()
                adapter_map = {"1": "aws", "2": "azure", "3": "gcp", "4": "provider-neutral"}
                adapter = adapter_map.get(sel, sel if sel in adapter_map.values() else "provider-neutral")

            inp_env = input(f"Target deployment environment (dev/staging/prod) [{environment}]: ").strip().lower()
            if inp_env:
                environment = inp_env

            inp_team = input(f"Owning engineering team [{team}]: ").strip()
            if inp_team:
                team = inp_team

            inp_workload = input(f"Workload category (application/networking/data-platform/general) [{workload_type}]: ").strip().lower()
            if inp_workload:
                workload_type = inp_workload

            if not output_dir:
                default_dir = f"./{consumer_id}"
                inp_dir = input(f"Destination directory [{default_dir}]: ").strip()
                output_dir = Path(inp_dir) if inp_dir else Path(default_dir)

        if not consumer_id:
            print("✖ Missing required argument '--name' / '--consumer-id'. Run with --help or --interactive.", file=sys.stderr)
            return EXIT_ERROR

        if not adapter:
            adapter = "provider-neutral"

        if not output_dir:
            output_dir = Path.cwd() / consumer_id

        try:
            scaffolder_cls = resolve_facade_attr("ConsumerScaffolder", ConsumerScaffolder)
            scaffolder = scaffolder_cls(
                consumer_id=consumer_id,
                adapter=adapter,
                environment=environment,
                workload_type=workload_type,
                team=team,
                repository=args.repository,
                output_dir=output_dir,
                platform_sha=args.platform_sha,
                terraform_version=args.terraform_version,
                force=args.force,
            )
            res = scaffolder.scaffold()

            if args.json:
                print(json.dumps(SecretSanitizer.sanitize_obj(res), indent=2))
            elif not args.quiet:
                print("==============================================================================")
                print(f"✔ Consumer Project Scaffolding Successful: {Color.bold(consumer_id)}")
                print("==============================================================================")
                print(f"Destination:     {Color.cyan(str(res['output_dir']))}")
                print(f"Cloud Adapter:   {Color.bold(res['adapter'])}")
                print(f"Environment:     {res['environment']}")
                print(f"Repository:      {res['repository']}")
                print(f"Platform SHA:    {res['platform_sha'][:8]}... ({res['platform_sha']})")
                print("------------------------------------------------------------------------------")
                print("Generated Components:")
                for f in res["files_created"]:
                    print(f"  • {f}")
                print("==============================================================================")
                print("Next Steps:")
                print(f"  1. Review configuration:  cat {output_dir}/infraflow.config.yaml")
                print(f"  2. Validate onboarding:   infraflow validate --config {output_dir}/infraflow.config.yaml")
                print(f"  3. Register in fleet:     infraflow register --config {output_dir}/infraflow.config.yaml")
                print("==============================================================================")
            return EXIT_OK

        except (ScaffoldingSecurityError, SecurityValidationError) as sse:
            print(f"[SECURITY ERROR] {sse}", file=sys.stderr)
            return EXIT_SECURITY
        except ScaffoldingError as se:
            print(f"[ERROR] {se}", file=sys.stderr)
            return EXIT_ERROR

    @staticmethod
    def handle_register(args: argparse.Namespace) -> int:
        """Validates and atomically registers consumer into fleet-manifest.yaml (G10.2)."""
        config_path = args.config
        if not config_path:
            candidate_cfg = Path.cwd() / "infraflow.config.yaml"
            if candidate_cfg.is_file():
                config_path = candidate_cfg
            else:
                print("✖ Missing consumer configuration. Specify --config /path/to/infraflow.config.yaml.", file=sys.stderr)
                return EXIT_ERROR

        manifest_arg = args.manifest
        if manifest_arg and str(manifest_arg) == "__DEFAULT__":
            manifest_arg = None

        try:
            registrar_cls = resolve_facade_attr("ConsumerRegistrar", ConsumerRegistrar)
            registrar = registrar_cls(
                config_path=config_path,
                manifest_path=manifest_arg,
                stage=args.stage,
                status=args.status,
                max_allowed_deletions=args.max_allowed_deletions,
                caller_workflow=args.caller_workflow,
                repository_override=args.repository,
            )
            res = registrar.register(dry_run=args.dry_run)

            if args.json:
                print(json.dumps(SecretSanitizer.sanitize_obj(res), indent=2))
            elif not args.quiet:
                if res.get("dry_run"):
                    entry = res["proposed_entry"]
                    print("==============================================================================")
                    print(f" InfraFlow Fleet Registration Preview ({Color.yellow('Dry-Run')})")
                    print("==============================================================================")
                    print(f"Target Manifest:          {res['manifest_path']}")
                    print(f"Consumer Identifier:      {Color.bold(entry['consumer_id'])}")
                    print(f"Repository Identity:      {Color.cyan(entry['repository'])}")
                    print(f"Target Adapter:           {entry['adapter']}")
                    print(f"Rollout Role:             {entry['upgrade_role']}")
                    print(f"Target Candidate SHA:     {entry['target_sha'][:8]}...")
                    print(f"Rollback Reference SHA:   {entry['rollback_sha'][:8]}...")
                    print(f"Max Allowed Deletions:    {entry['max_allowed_deletions']}")
                    print(f"Caller Workflow:          {entry['caller_workflow']}")
                    print("------------------------------------------------------------------------------")
                    print(f"Existing Consumers:       {res['existing_consumer_count']}")
                    print(f"Projected Total:          {res['projected_consumer_count']}")
                    print("==============================================================================")
                    print(f"[{Color.yellow('PREVIEW')}] Validation passed. Zero disk modifications made. Omit --dry-run to commit.")
                    print("==============================================================================")
                else:
                    print("==============================================================================")
                    print(f"✔ Consumer Registration Committed: {Color.bold(res['consumer_id'])}")
                    print("==============================================================================")
                    print(f"Target Manifest:          {res['manifest_path']}")
                    print(f"Registered Repository:    {Color.cyan(res['repository'])}")
                    print(f"Rollout Role:             {res['upgrade_role']}")
                    print(f"Status:                   {res['status']}")
                    print(f"Fleet Consumers Total:    {res['new_count']} (previously {res['previous_count']})")
                    print("==============================================================================")
            return EXIT_OK

        except (RegistrationSecurityError, SecurityValidationError) as rse:
            print(f"[SECURITY ERROR] {rse}", file=sys.stderr)
            return EXIT_SECURITY
        except RegistrationError as reg_err:
            print(f"[ERROR] {reg_err}", file=sys.stderr)
            return EXIT_ERROR

    @staticmethod
    def handle_lock(args: argparse.Namespace) -> int:
        """Inspects state locks across platform targets."""
        if getattr(args, "lock_action", None) != "inspect":
            print("[ERROR] Subcommand 'infraflow lock' requires an action (e.g. 'inspect'). Run 'infraflow lock --help'.", file=sys.stderr)
            return EXIT_ERROR

        key = args.key
        if args.lock_dir:
            lock_dir = Path(args.lock_dir).resolve()
        elif is_source_checkout():
            lock_dir = (get_source_repo_root() / ".infraflow" / "locks").resolve()
        else:
            lock_dir = get_default_lock_dir()

        try:
            driver_cls = resolve_facade_attr("LocalFSDriver", LocalFSDriver)
            driver = driver_cls(base_dir=lock_dir)
            record = driver.inspect(key)
            hwm = driver.get_high_water_mark(key)

            if record is None:
                if args.json:
                    print(json.dumps({
                        "status": "UNLOCKED",
                        "key": key,
                        "high_water_mark": hwm,
                        "record": None,
                    }, indent=2))
                elif not args.quiet:
                    print("==============================================================================")
                    print(" InfraFlow Distributed State Lock Inspector")
                    print("==============================================================================")
                    print(f"Target Key:               {Color.cyan(key)}")
                    print(f"Status:                   {Color.green('UNLOCKED')} (No active lock held)")
                    print(f"Storage Directory:        {lock_dir}")
                    print(f"Durable High-Water Mark:  {hwm}")
                    print("==============================================================================")
                return EXIT_OK

            is_expired = record.is_expired()
            desc = record.descriptor
            lease = record.lease
            owner_runner = desc.owner_identity.get("runner_id") or desc.owner_identity.get("actor") or "unknown"
            workflow_name = desc.owner_identity.get("workflow_name") or "manual"

            status_str = "EXPIRED" if is_expired else "ACTIVE"
            status_colored = Color.yellow("EXPIRED") if is_expired else Color.red("ACTIVE (LOCKED)")

            if args.json:
                out_dict = record.to_dict()
                out_dict["status"] = status_str
                out_dict["is_expired"] = is_expired
                out_dict["high_water_mark"] = hwm
                print(json.dumps(out_dict, indent=2))
            elif not args.quiet:
                print("==============================================================================")
                print(" InfraFlow Distributed State Lock Inspector")
                print("==============================================================================")
                print(f"Target Key:               {Color.cyan(key)}")
                print(f"Resource Fingerprint:     {desc.resource_fingerprint}")
                print(f"Status:                   {status_colored}")
                print(f"Lock ID:                  {desc.lock_id}")
                print(f"Fencing Token:            {Color.bold(str(lease.fencing_token))}")
                print(f"Lease Generation:         {lease.lease_generation}")
                print(f"Current Owner:            {Color.bold(owner_runner)} (workflow: {workflow_name})")
                print(f"Purpose:                  {desc.purpose}")
                provider = desc.backend_target.get("provider", "local")
                storage_loc = desc.backend_target.get("storage_location", "local")
                state_key = desc.backend_target.get("state_key", "default")
                print(f"Backend Target:           {provider}://{storage_loc}/{state_key}")
                print(f"Acquired At:              {lease.acquired_at}")
                print(f"Expires At:               {lease.expires_at}")
                print(f"Renewal Count:            {lease.renewal_count}")
                print(f"Durable High-Water Mark:  {hwm}")
                print(f"Payload Integrity SHA256: {record.payload_sha256[:16]}... (VALID)")
                print("==============================================================================")
            return EXIT_OK

        except (SecurityViolationError, ResourceIdentityError) as se:
            print(f"[SECURITY ERROR] {se}", file=sys.stderr)
            return EXIT_SECURITY
        except LockError as le:
            print(f"[LOCK ERROR] {le}", file=sys.stderr)
            return EXIT_ERROR
        except Exception as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return EXIT_ERROR
