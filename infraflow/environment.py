"""Cross-platform path, binary, fleet, and packaged-script discovery helpers."""

import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from infraflow.resources import (
    get_policies_dir as res_get_policies_dir,
    get_scripts_dir as res_get_scripts_dir,
    get_source_repo_root,
    is_source_checkout,
    load_packaged_script,
)


def resolve_facade_attr(symbol_name: str, default: Any) -> Any:
    """Resolves a callable/object via infraflow.cli when loaded so facade mocks apply cleanly."""
    cli_mod = sys.modules.get("infraflow.cli")
    if cli_mod is not None:
        return getattr(cli_mod, symbol_name, default)
    return default


def get_repo_root() -> Path:
    """Discovers the InfraFlow platform repository root across checkout and installed modes."""
    if "INFRAFLOW_REPO_ROOT" in os.environ:
        p = Path(os.environ["INFRAFLOW_REPO_ROOT"]).resolve()
        if p.is_dir():
            return p

    if is_source_checkout():
        root = get_source_repo_root()
        if root is not None:
            return root

    cwd = Path.cwd().resolve()
    if (cwd / "scripts" / "simulate-drift.py").is_file():
        return cwd

    try:
        return res_get_scripts_dir().parent
    except Exception:
        return Path(__file__).resolve().parent.parent


def get_scripts_dir() -> Path:
    """Locates the platform scripts directory containing underlying automation modules."""
    if "INFRAFLOW_SCRIPTS_DIR" in os.environ:
        p = Path(os.environ["INFRAFLOW_SCRIPTS_DIR"]).resolve()
        if p.is_dir():
            return p
    return res_get_scripts_dir()


def get_policies_dir() -> Path:
    """Locates the platform policies directory containing Rego policies."""
    if "INFRAFLOW_POLICIES_DIR" in os.environ:
        p = Path(os.environ["INFRAFLOW_POLICIES_DIR"]).resolve()
        if p.is_dir():
            return p
    return res_get_policies_dir()


def resolve_platform_dir(anchor: Optional[Path] = None) -> Path:
    """Resolves the platform repository directory without machine-specific path assumptions."""
    env_dir = os.environ.get("INFRAFLOW_PLATFORM_DIR") or os.environ.get("INFRAFLOW_REPO_ROOT")
    if env_dir:
        cand = Path(env_dir).expanduser().resolve()
        if cand.is_dir():
            return cand

    if anchor is not None:
        base = anchor.resolve()
        for cand in (base / ".infraflow-platform", base.parent / "infraflow", base):
            if (cand / "config" / "fleet-manifest.yaml").is_file() or (cand / "policies").is_dir():
                return cand

    repo_root = get_repo_root()
    if (repo_root / "config" / "fleet-manifest.yaml").is_file() or (repo_root / "policies").is_dir():
        return repo_root

    return Path.cwd().resolve()


def resolve_fleet_root(platform_dir: Optional[Path] = None) -> Path:
    """Resolves the local fleet directory containing consumer clones or embedded fixtures."""
    env_fleet = os.environ.get("INFRAFLOW_FLEET_ROOT")
    if env_fleet:
        cand = Path(env_fleet).expanduser().resolve()
        if cand.is_dir():
            return cand

    base_platform = platform_dir.resolve() if platform_dir else resolve_platform_dir()
    parent_dir = base_platform.parent
    if any(
        (parent_dir / name).is_dir()
        for name in (
            "infraflow-consumer-networking",
            "infraflow-consumer-application",
            "infraflow-consumer-data-platform",
        )
    ):
        return parent_dir

    fixtures_consumers = base_platform / "fixtures" / "consumers"
    if fixtures_consumers.is_dir():
        return fixtures_consumers

    return parent_dir


def find_binary(name: str) -> Optional[str]:
    """Finds an executable binary across PATH, RUNNER_TEMP, and platform-specific standard paths."""
    found = shutil.which(name)
    if found:
        return found

    runner_temp = os.environ.get("RUNNER_TEMP")
    if runner_temp:
        rt_cand = Path(runner_temp) / "bin" / name
        if rt_cand.is_file() and os.access(rt_cand, os.X_OK):
            return str(rt_cand)

    if os.name != "nt":
        candidates = [
            os.path.expanduser(f"~/.local/bin/{name}"),
            f"/usr/local/bin/{name}",
            f"/usr/bin/{name}",
            f"/bin/{name}",
        ]
        for cand in candidates:
            if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    else:
        user_profile = os.environ.get("USERPROFILE", "")
        if user_profile:
            win_candidates = [
                Path(user_profile) / "bin" / f"{name}.exe",
                Path(user_profile) / "AppData" / "Local" / "Programs" / name / f"{name}.exe",
            ]
            for wcand in win_candidates:
                if wcand.is_file():
                    return str(wcand)

    return None


def get_environment_with_local_bin() -> Dict[str, str]:
    """Returns a subprocess environment ensuring ~/.local/bin is in PATH on Unix."""
    env = os.environ.copy()
    if os.name != "nt":
        local_bin = os.path.expanduser("~/.local/bin")
        current_path = env.get("PATH", "")
        if local_bin not in current_path:
            env["PATH"] = f"{local_bin}:{current_path}"
    return env


def load_script_module(module_name: str, script_name: str):
    """Loads an existing platform script dynamically via importlib."""
    return load_packaged_script(script_name, module_name)
