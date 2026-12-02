"""Cross-platform path, binary, fleet, and packaged-script discovery helpers."""

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from infraflow.resources import (
    get_policies_dir as res_get_policies_dir,
    get_scripts_dir as res_get_scripts_dir,
    get_source_repo_root,
    is_source_checkout,
    load_packaged_script,
)

DEFAULT_CONSUMER_SPECS: Tuple[Dict[str, str], ...] = (
    {
        "consumer_id": "consumer-networking",
        "repo_name": "infraflow-consumer-networking",
        "workload_type": "networking",
    },
    {
        "consumer_id": "consumer-application",
        "repo_name": "infraflow-consumer-application",
        "workload_type": "application",
    },
    {
        "consumer_id": "consumer-data-platform",
        "repo_name": "infraflow-consumer-data-platform",
        "workload_type": "data-platform",
    },
)


@dataclass(frozen=True)
class FleetSelection:
    """Resolved fleet root and discovery mode enforcing single-source consistency."""

    root: Path
    source: str  # explicit_arg | env | siblings_complete | siblings_partial | fixtures | missing
    is_authoritative: bool
    present_siblings: int
    total_consumers: int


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


def _is_non_symlink_dir(path: Path) -> bool:
    """Returns True when path is an existing regular directory (never a symlink)."""
    return path.is_dir() and not os.path.islink(path)


def _normalize_consumer_specs(consumers: Optional[Sequence[Dict[str, Any]]]) -> List[Dict[str, str]]:
    """Normalizes consumer metadata dicts into {consumer_id, repo_name, workload_type} entries."""
    if consumers is None:
        return [dict(item) for item in DEFAULT_CONSUMER_SPECS]
    specs: List[Dict[str, str]] = []
    for c in consumers:
        repo_raw = str(c.get("repository") or c.get("name") or "")
        repo_name = repo_raw.split("/")[-1] if repo_raw else ""
        cid = str(c.get("consumer_id") or "")
        w_type = str(c.get("workload_type") or c.get("workload") or "")
        specs.append(
            {
                "consumer_id": cid,
                "repo_name": repo_name,
                "workload_type": w_type,
            }
        )
    return specs


def resolve_fleet_selection(
    platform_dir: Optional[Path] = None,
    explicit_fleet_root: Optional[Path] = None,
    consumers: Optional[Sequence[Dict[str, Any]]] = None,
) -> FleetSelection:
    """
    Resolves fleet root consistently across all platform tools without mixing real
    sibling checkouts and test fixtures.

    Precedence:
      1. explicit_fleet_root (--fleet-root) is strictly authoritative.
      2. INFRAFLOW_FLEET_ROOT environment variable is strictly authoritative.
      3. Automatic discovery checks sibling repositories alongside platform_dir:
         - All expected siblings present -> select sibling root ("siblings_complete").
         - Partially present siblings -> stay on sibling root and fail closed ("siblings_partial").
         - Zero siblings present -> select complete fixtures/consumers root if available ("fixtures"),
           otherwise "missing".
    """
    specs = _normalize_consumer_specs(consumers)

    if explicit_fleet_root is not None:
        return FleetSelection(
            root=Path(explicit_fleet_root).expanduser().resolve(),
            source="explicit_arg",
            is_authoritative=True,
            present_siblings=0,
            total_consumers=len(specs),
        )

    env_fleet = os.environ.get("INFRAFLOW_FLEET_ROOT", "").strip()
    if env_fleet:
        return FleetSelection(
            root=Path(env_fleet).expanduser().resolve(),
            source="env",
            is_authoritative=True,
            present_siblings=0,
            total_consumers=len(specs),
        )

    base_platform = platform_dir.resolve() if platform_dir else resolve_platform_dir()
    sibling_root = base_platform.parent

    present_siblings = 0
    for spec in specs:
        candidates = [c for c in (spec["repo_name"], spec["consumer_id"]) if c]
        if any(_is_non_symlink_dir(sibling_root / name) for name in candidates):
            present_siblings += 1

    if specs and present_siblings == len(specs):
        return FleetSelection(
            root=sibling_root,
            source="siblings_complete",
            is_authoritative=False,
            present_siblings=present_siblings,
            total_consumers=len(specs),
        )

    if present_siblings > 0:
        return FleetSelection(
            root=sibling_root,
            source="siblings_partial",
            is_authoritative=False,
            present_siblings=present_siblings,
            total_consumers=len(specs),
        )

    fixtures_root = base_platform / "fixtures" / "consumers"
    workload_specs = [s["workload_type"] for s in specs if s["workload_type"]]
    if _is_non_symlink_dir(fixtures_root) and (
        not workload_specs or all(_is_non_symlink_dir(fixtures_root / w) for w in workload_specs)
    ):
        return FleetSelection(
            root=fixtures_root,
            source="fixtures",
            is_authoritative=False,
            present_siblings=0,
            total_consumers=len(specs),
        )

    return FleetSelection(
        root=sibling_root,
        source="missing",
        is_authoritative=False,
        present_siblings=0,
        total_consumers=len(specs),
    )


def resolve_consumer_directory(
    selection: FleetSelection, consumer: Dict[str, Any]
) -> Optional[Path]:
    """
    Resolves a single consumer directory strictly within the chosen FleetSelection
    without falling back across disparate sources or substituting fixtures.
    """
    spec = _normalize_consumer_specs([consumer])[0]
    repo_name = spec["repo_name"]
    cid = spec["consumer_id"]
    w_type = spec["workload_type"]

    if selection.source in ("siblings_complete", "siblings_partial"):
        candidates = [selection.root / name for name in (repo_name, cid) if name]
    elif selection.source == "fixtures":
        candidates = [selection.root / w_type] if w_type else []
    elif selection.source in ("explicit_arg", "env"):
        candidates = []
        if repo_name:
            candidates.append(selection.root / repo_name)
        if cid:
            candidates.append(selection.root / cid)
        if w_type:
            candidates.append(selection.root / w_type)
            candidates.append(selection.root / "fixtures" / "consumers" / w_type)
    else:
        return None

    for cand in candidates:
        if _is_non_symlink_dir(cand):
            return cand
    return None


def resolve_fleet_root(
    platform_dir: Optional[Path] = None,
    explicit_fleet_root: Optional[Path] = None,
    consumers: Optional[Sequence[Dict[str, Any]]] = None,
) -> Path:
    """Resolves the local fleet directory containing consumer clones or embedded fixtures."""
    return resolve_fleet_selection(
        platform_dir=platform_dir,
        explicit_fleet_root=explicit_fleet_root,
        consumers=consumers,
    ).root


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
