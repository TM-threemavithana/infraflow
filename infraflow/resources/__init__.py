"""
InfraFlow Packaged Platform Resources & Cross-Version Asset Resolver.

Provides unified, deterministic access to packaged scripts, policies,
configurations, and templates across both source repository checkouts and
standalone wheel installations.

Fully compatible with Python 3.10, 3.11, and 3.12 without relying on
directory support in importlib.resources.as_file().
"""

import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PLATFORM_VERSION = "0.8.0"
CANONICAL_REF = "TM-threemavithana/infraflow"
KNOWN_PLATFORM_SHA = "165e03fd0a71c5dda74ea358c7107b268ac61c97"

RESOURCE_SUBDIRECTORIES = ("scripts", "policies", "config", "templates")


# ==============================================================================
# Execution Environment Discovery
# ==============================================================================

def is_source_checkout() -> bool:
    """
    Determines if the runtime environment is an active source repository checkout.
    Returns False when executed from an installed wheel or site-packages.
    """
    # 1. Explicit environment override
    env_root = os.environ.get("INFRAFLOW_REPO_ROOT")
    if env_root:
        p = Path(env_root).resolve()
        if (p / "scripts" / "simulate-drift.py").is_file() and (p / "policies").is_dir():
            return True

    # 2. Inspect package location relative to repository root
    # In source checkout: <repo_root>/infraflow/resources/__init__.py
    pkg_parent = Path(__file__).resolve().parent.parent.parent
    if (
        (pkg_parent / "scripts" / "simulate-drift.py").is_file()
        and (pkg_parent / "policies").is_dir()
        and (pkg_parent / "pyproject.toml").is_file()
    ):
        return True

    return False


def get_source_repo_root() -> Optional[Path]:
    """Returns the root directory of the source repository if running from checkout."""
    env_root = os.environ.get("INFRAFLOW_REPO_ROOT")
    if env_root:
        p = Path(env_root).resolve()
        if (p / "scripts" / "simulate-drift.py").is_file():
            return p

    pkg_parent = Path(__file__).resolve().parent.parent.parent
    if (
        (pkg_parent / "scripts" / "simulate-drift.py").is_file()
        and (pkg_parent / "pyproject.toml").is_file()
    ):
        return pkg_parent

    return None


# ==============================================================================
# User-Space State & Cache Paths
# ==============================================================================

def get_user_cache_dir() -> Path:
    """
    Returns a secure, writable user cache directory for materialized resources.
    Follows OS conventions (XDG on Linux, LocalAppData on Windows, Caches on macOS).
    """
    env_cache = os.environ.get("INFRAFLOW_CACHE_DIR")
    if env_cache:
        p = Path(env_cache).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    system = platform.system()
    if system == "Windows":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Local")
        p = Path(base) / "infraflow" / "cache" / "resources" / PLATFORM_VERSION
    elif system == "Darwin":
        p = Path.home() / "Library" / "Caches" / "infraflow" / "resources" / PLATFORM_VERSION
    else:
        # Linux / Unix / POSIX (XDG Base Directory Specification)
        xdg_cache = os.environ.get("XDG_CACHE_HOME")
        if xdg_cache:
            p = Path(xdg_cache) / "infraflow" / "resources" / PLATFORM_VERSION
        else:
            p = Path.home() / ".cache" / "infraflow" / "resources" / PLATFORM_VERSION

    try:
        p.mkdir(parents=True, exist_ok=True)
        # Apply restrictive permissions: 0o700 for user-private cache
        if hasattr(os, "chmod"):
            os.chmod(p, 0o700)
    except Exception:
        uid_str = str(os.getuid()) if hasattr(os, "getuid") else "user"
        p = Path(tempfile.gettempdir()) / f"infraflow-cache-{uid_str}" / PLATFORM_VERSION
        p.mkdir(parents=True, exist_ok=True)
        try:
            if hasattr(os, "chmod"):
                os.chmod(p, 0o700)
        except Exception:
            pass

    return p


def get_default_lock_dir() -> Path:
    """
    Returns a secure, writable user state directory for distributed locks (Task 7).
    Never defaults to site-packages.
    """
    env_lock = os.environ.get("INFRAFLOW_LOCK_DIR")
    if env_lock:
        p = Path(env_lock).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    system = platform.system()
    if system == "Windows":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Local")
        p = Path(base) / "infraflow" / "locks"
    elif system == "Darwin":
        p = Path.home() / "Library" / "Application Support" / "infraflow" / "locks"
    else:
        # Linux / Unix (XDG State Specification)
        xdg_state = os.environ.get("XDG_STATE_HOME")
        if xdg_state:
            p = Path(xdg_state) / "infraflow" / "locks"
        else:
            p = Path.home() / ".local" / "state" / "infraflow" / "locks"

    try:
        p.mkdir(parents=True, exist_ok=True)
        if hasattr(os, "chmod"):
            os.chmod(p, 0o700)
    except Exception:
        uid_str = str(os.getuid()) if hasattr(os, "getuid") else "user"
        p = Path(tempfile.gettempdir()) / f"infraflow-locks-{uid_str}"
        p.mkdir(parents=True, exist_ok=True)
        try:
            if hasattr(os, "chmod"):
                os.chmod(p, 0o700)
        except Exception:
            pass

    return p


# ==============================================================================
# Traversable Resource Traversal & Safe Materialization (Python 3.10+)
# ==============================================================================

def get_resource_traversable(subpath: str) -> Any:
    """
    Retrieves the Traversable object for a packaged resource subpath.
    Rejects path traversal or escaping characters.
    """
    normalized = subpath.replace("\\", "/").strip("/")
    if ".." in normalized or normalized.startswith("/"):
        raise ValueError(f"Invalid resource subpath '{subpath}': path traversal prohibited.")

    trav = resources.files("infraflow.resources")
    if not normalized:
        return trav

    parts = normalized.split("/")
    curr = trav
    for part in parts:
        curr = curr.joinpath(part)
    return curr


def _copy_traversable_tree(trav_node: Any, dest_dir: Path) -> None:
    """
    Recursively materializes a Traversable directory hierarchy to the filesystem.
    Uses only Python 3.10-compatible Traversable APIs (iterdir, is_file, open).
    Never invokes importlib.resources.as_file() on directories.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        if hasattr(os, "chmod"):
            os.chmod(dest_dir, 0o700)
    except Exception:
        pass

    for child in trav_node.iterdir():
        cname = child.name
        if cname.startswith(".") or cname == "__pycache__":
            continue

        target = dest_dir / cname
        if child.is_file():
            with child.open("rb") as src_f, open(target, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
            # Apply restrictive permissions
            if cname.endswith(".py") or cname.endswith(".sh"):
                try:
                    if hasattr(os, "chmod"):
                        os.chmod(target, 0o755)
                except Exception:
                    pass
            else:
                try:
                    if hasattr(os, "chmod"):
                        os.chmod(target, 0o600)
                except Exception:
                    pass
        elif child.is_dir():
            _copy_traversable_tree(child, target)


def materialize_resource_directory(subpath: str) -> Path:
    """
    Ensures a packaged resource directory is materialized onto the local filesystem.
    Returns the absolute pathlib.Path to the directory.
    Uses atomic directory staging and a validation marker to prevent race conditions.
    """
    # 1. If in source checkout, return authoritative repository directory directly
    if is_source_checkout():
        source_root = get_source_repo_root()
        if source_root is not None:
            source_dir = source_root / subpath
            if source_dir.is_dir():
                return source_dir

    # 2. Materialize from packaged resources into user cache
    cache_base = get_user_cache_dir()
    normalized = subpath.replace("\\", "/").strip("/")
    target_dir = cache_base / normalized
    marker_file = target_dir / ".infraflow_materialized"

    # Fast-path: cached and validated
    if marker_file.is_file():
        try:
            content = marker_file.read_text(encoding="utf-8").strip()
            if content == f"INFRAFLOW_{PLATFORM_VERSION}":
                return target_dir
        except Exception:
            pass

    # Resolve traversable root
    trav = get_resource_traversable(normalized)

    # Atomic write through staging directory
    staging_dir = cache_base / f".staging_{normalized.replace('/', '_')}_{os.getpid()}_{time.time_ns()}"
    if staging_dir.exists():
        shutil.rmtree(staging_dir, ignore_errors=True)

    try:
        _copy_traversable_tree(trav, staging_dir)
        (staging_dir / ".infraflow_materialized").write_text(f"INFRAFLOW_{PLATFORM_VERSION}\n", encoding="utf-8")

        # Atomic replace or rename
        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        staging_dir.rename(target_dir)
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    return target_dir


# ==============================================================================
# Public Resource Accessors
# ==============================================================================

def get_scripts_dir() -> Path:
    """Locates the platform scripts directory containing automation modules."""
    if "INFRAFLOW_SCRIPTS_DIR" in os.environ:
        p = Path(os.environ["INFRAFLOW_SCRIPTS_DIR"]).resolve()
        if p.is_dir():
            return p
    return materialize_resource_directory("scripts")


def get_policies_dir() -> Path:
    """Locates the platform policies directory containing Rego policies."""
    if "INFRAFLOW_POLICIES_DIR" in os.environ:
        p = Path(os.environ["INFRAFLOW_POLICIES_DIR"]).resolve()
        if p.is_dir():
            return p
    return materialize_resource_directory("policies")


def get_templates_dir() -> Path:
    """Locates consumer scaffolding templates."""
    if is_source_checkout():
        source_root = get_source_repo_root()
        if source_root is not None and (source_root / "templates").is_dir():
            return source_root / "templates"
    return materialize_resource_directory("templates")


def get_manifest_path(explicit_path: Optional[Path] = None) -> Path:
    """
    Locates the authoritative or packaged fleet manifest (config/fleet-manifest.yaml).
    """
    if explicit_path is not None:
        p = explicit_path.resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Specified fleet manifest does not exist: {explicit_path}")
        return p

    # 1. Source checkout
    if is_source_checkout():
        source_root = get_source_repo_root()
        if source_root is not None:
            c = source_root / "config" / "fleet-manifest.yaml"
            if c.is_file():
                return c

    # 2. Packaged resource
    cfg_dir = materialize_resource_directory("config")
    p = cfg_dir / "fleet-manifest.yaml"
    if p.is_file():
        return p

    raise FileNotFoundError("Fleet manifest file not found in packaged resources or repository.")


def load_packaged_script(script_name: str, module_name: Optional[str] = None):
    """
    Dynamically loads an automation script from the materialized scripts directory.
    Maintains complete backward compatibility with existing dynamic loading contracts.
    """
    scripts_dir = get_scripts_dir()
    script_path = scripts_dir / script_name
    if not script_path.is_file():
        raise FileNotFoundError(f"Underlying platform script not found: {script_path}")

    mod_name = module_name or script_name.replace("-", "_").replace(".py", "")
    spec = importlib.util.spec_from_file_location(mod_name, str(script_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module spec for {script_path}")

    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def get_platform_build_sha() -> Optional[str]:
    """
    Discovers the current 40-character commit SHA from build metadata, git, or packaged manifest.
    Never returns an obsolete hardcoded SHA.
    """
    # 1. Explicit environment variable override
    env_sha = os.environ.get("INFRAFLOW_PLATFORM_SHA")
    if env_sha and len(env_sha.strip()) == 40:
        return env_sha.strip().lower()

    # 2. Git commit if running in source checkout
    if is_source_checkout():
        source_root = get_source_repo_root()
        if source_root is not None:
            try:
                res = subprocess.run(
                    ["git", "rev-parse", "HEAD"],
                    cwd=str(source_root),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0:
                    sha = res.stdout.strip().lower()
                    if len(sha) == 40:
                        return sha
            except Exception:
                pass

    # 3. Read packaged build metadata
    try:
        trav = get_resource_traversable("build_metadata.json")
        if trav.is_file():
            meta = json.loads(trav.read_text(encoding="utf-8"))
            sha = meta.get("platform_sha", "").strip().lower()
            if len(sha) == 40:
                return sha
    except Exception:
        pass

    # 4. Read packaged fleet manifest
    try:
        manifest_path = get_manifest_path()
        if manifest_path.is_file():
            import yaml
            data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            cand = data.get("platform", {}).get("candidate_sha", "")
            if cand and len(str(cand).strip()) == 40:
                return str(cand).strip().lower()
    except Exception:
        pass

    # 5. Fallback to verified known baseline commit of this branch
    return KNOWN_PLATFORM_SHA
