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
    """Resolved fleet root, discovery source, and uniform directory layout."""

    root: Path
    source: str  # explicit_arg | env | siblings_complete | siblings_partial | fixtures | missing
    layout: str  # repository | consumer_id | workload | incomplete
    is_authoritative: bool
    is_complete: bool
    present_siblings: int
    total_consumers: int
    partial_layout: Optional[str] = None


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


def _spec_candidate_for_layout(root: Path, spec: Dict[str, str], layout: str) -> Optional[Path]:
    """Returns the single expected consumer path inside root for a given layout name."""
    if layout == "repository":
        name = spec["repo_name"]
    elif layout == "consumer_id":
        name = spec["consumer_id"]
    elif layout == "workload":
        name = spec["workload_type"]
    else:
        return None
    return (root / name) if name else None


def _select_uniform_layout(root: Path, specs: List[Dict[str, str]]) -> Tuple[str, bool, Optional[str]]:
    """
    Evaluates candidate consumer layouts across the entire expected fleet.
    Returns (layout, is_complete, partial_layout) without mixing directories from
    disparate layouts or falling back to nested fixtures.
    """
    if not specs or not _is_non_symlink_dir(root):
        return "incomplete", False, None

    best_partial_layout: Optional[str] = None
    best_partial_count = 0

    for layout in ("repository", "consumer_id", "workload"):
        matches = 0
        for spec in specs:
            cand = _spec_candidate_for_layout(root, spec, layout)
            if cand is not None and _is_non_symlink_dir(cand):
                matches += 1
        if matches == len(specs):
            return layout, True, layout
        if matches > best_partial_count:
            best_partial_count = matches
            best_partial_layout = layout

    return "incomplete", False, best_partial_layout


def resolve_fleet_selection(
    platform_dir: Optional[Path] = None,
    explicit_fleet_root: Optional[Path] = None,
    consumers: Optional[Sequence[Dict[str, Any]]] = None,
) -> FleetSelection:
    """
    Resolves fleet root and uniform directory layout consistently across all tools.

    Precedence:
      1. explicit_fleet_root (any supplied Path, including Path(".")) is strictly authoritative.
      2. INFRAFLOW_FLEET_ROOT environment variable is strictly authoritative.
      3. When explicit_fleet_root is None and INFRAFLOW_FLEET_ROOT is unset, automatic
         discovery evaluates sibling repositories next to platform_dir:
         - Complete sibling fleet -> ("siblings_complete", uniform layout, is_complete=True)
         - Partial sibling fleet -> ("siblings_partial", "incomplete", is_complete=False)
         - Zero siblings -> ("fixtures", "workload", is_complete=True) when complete fixtures exist,
           otherwise ("missing", "incomplete", is_complete=False).
    """
    specs = _normalize_consumer_specs(consumers)

    if explicit_fleet_root is not None:
        root = Path(explicit_fleet_root).expanduser().resolve()
        layout, is_complete, partial_layout = _select_uniform_layout(root, specs)
        return FleetSelection(
            root=root,
            source="explicit_arg",
            layout=layout,
            is_authoritative=True,
            is_complete=is_complete,
            present_siblings=0,
            total_consumers=len(specs),
            partial_layout=partial_layout,
        )

    env_fleet = os.environ.get("INFRAFLOW_FLEET_ROOT", "").strip()
    if env_fleet:
        root = Path(env_fleet).expanduser().resolve()
        layout, is_complete, partial_layout = _select_uniform_layout(root, specs)
        return FleetSelection(
            root=root,
            source="env",
            layout=layout,
            is_authoritative=True,
            is_complete=is_complete,
            present_siblings=0,
            total_consumers=len(specs),
            partial_layout=partial_layout,
        )

    base_platform = platform_dir.resolve() if platform_dir else resolve_platform_dir()
    sibling_root = base_platform.parent

    repo_matches = sum(
        1
        for spec in specs
        if spec["repo_name"] and _is_non_symlink_dir(sibling_root / spec["repo_name"])
    )
    cid_matches = sum(
        1
        for spec in specs
        if spec["consumer_id"] and _is_non_symlink_dir(sibling_root / spec["consumer_id"])
    )
    present_siblings = max(repo_matches, cid_matches)

    if specs and repo_matches == len(specs):
        return FleetSelection(
            root=sibling_root,
            source="siblings_complete",
            layout="repository",
            is_authoritative=False,
            is_complete=True,
            present_siblings=len(specs),
            total_consumers=len(specs),
            partial_layout="repository",
        )
    if specs and cid_matches == len(specs):
        return FleetSelection(
            root=sibling_root,
            source="siblings_complete",
            layout="consumer_id",
            is_authoritative=False,
            is_complete=True,
            present_siblings=len(specs),
            total_consumers=len(specs),
            partial_layout="consumer_id",
        )

    if present_siblings > 0:
        partial = "repository" if repo_matches >= cid_matches else "consumer_id"
        return FleetSelection(
            root=sibling_root,
            source="siblings_partial",
            layout="incomplete",
            is_authoritative=False,
            is_complete=False,
            present_siblings=present_siblings,
            total_consumers=len(specs),
            partial_layout=partial,
        )

    fixtures_root = base_platform / "fixtures" / "consumers"
    workload_specs = [s["workload_type"] for s in specs if s["workload_type"]]
    if _is_non_symlink_dir(fixtures_root) and (
        bool(specs)
        and bool(workload_specs)
        and len(workload_specs) == len(specs)
        and all(_is_non_symlink_dir(fixtures_root / w) for w in workload_specs)
    ):
        return FleetSelection(
            root=fixtures_root,
            source="fixtures",
            layout="workload",
            is_authoritative=False,
            is_complete=True,
            present_siblings=0,
            total_consumers=len(specs),
            partial_layout="workload",
        )

    return FleetSelection(
        root=sibling_root,
        source="missing",
        layout="incomplete",
        is_authoritative=False,
        is_complete=False,
        present_siblings=0,
        total_consumers=len(specs),
        partial_layout=None,
    )


def resolve_consumer_directory(
    selection: FleetSelection, consumer: Dict[str, Any]
) -> Optional[Path]:
    """
    Resolves a single consumer directory strictly under the chosen uniform layout.
    Never mixes directories across layouts or substitutes nested fixtures.
    """
    spec = _normalize_consumer_specs([consumer])[0]
    active_layout = selection.layout if selection.is_complete else selection.partial_layout
    if not active_layout:
        return None
    cand = _spec_candidate_for_layout(selection.root, spec, active_layout)
    if cand is not None and _is_non_symlink_dir(cand):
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
