"""
InfraFlow Packaged Platform Resources & Cross-Version Asset Resolver.

Provides unified, deterministic access to packaged scripts, policies,
configurations, and templates across both source repository checkouts and
standalone wheel installations.

Fully compatible with Python 3.10, 3.11, and 3.12 without relying on
directory support in importlib.resources.as_file().
"""

import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from infraflow.constants import PLATFORM_CANONICAL_REF as CANONICAL_REF, PLATFORM_VERSION

RE_HEX_40 = re.compile(r"^[0-9a-f]{40}$")


def is_valid_hex_sha(sha: Optional[str]) -> bool:
    """Validates that a string is a strict 40-character hexadecimal SHA."""
    if not sha or not isinstance(sha, str):
        return False
    return bool(RE_HEX_40.match(sha.strip().lower()))


APPROVED_RESOURCE_ROOTS = frozenset({"scripts", "policies", "config", "templates"})

APPROVED_SCRIPTS = frozenset({
    "analyze-plan.py",
    "assess-destruction.py",
    "audit-consumer-fleet.py",
    "emit-telemetry.py",
    "generate-compliance-dashboard.py",
    "infraflow-cli.py",
    "kms-envelope.py",
    "orchestrate-campaign.py",
    "plan-fleet-upgrade.py",
    "run-python-tests.py",
    "run_azure_negative_tests.py",
    "scan-secrets.py",
    "simulate-drift.py",
    "validate-consumer.py",
    "validate-local.sh",
    "validate-terraform-safety.py",
    "verify-operational-maturity.py",
    "verify-plan-integrity.py",
    "verify-plan-lifecycle.py",
})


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
        p = Path(base) / "infraflow" / "cache" / "resources"
    elif system == "Darwin":
        p = Path.home() / "Library" / "Caches" / "infraflow" / "resources"
    else:
        # Linux / Unix / POSIX (XDG Base Directory Specification)
        xdg_cache = os.environ.get("XDG_CACHE_HOME")
        if xdg_cache:
            p = Path(xdg_cache) / "infraflow" / "resources"
        else:
            p = Path.home() / ".cache" / "infraflow" / "resources"

    try:
        p.mkdir(parents=True, exist_ok=True)
        if hasattr(os, "chmod"):
            os.chmod(p, 0o700)
    except Exception:
        uid_str = str(os.getuid()) if hasattr(os, "getuid") else "user"
        p = Path(tempfile.gettempdir()) / f"infraflow-cache-{uid_str}"
        p.mkdir(parents=True, exist_ok=True)
        try:
            if hasattr(os, "chmod"):
                os.chmod(p, 0o700)
        except Exception:
            pass

    return p


def get_default_lock_dir() -> Path:
    """
    Returns a secure, writable user state directory for distributed locks.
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

def validate_resource_subpath(subpath: str) -> List[str]:
    """
    Validates and normalizes resource subpaths.
    Strictly rejects null bytes, absolute paths, directory traversal components,
    and references outside approved resource roots.
    """
    if not isinstance(subpath, str):
        raise ValueError("Resource subpath must be a string.")
    if "\0" in subpath:
        raise ValueError("Null bytes are prohibited in resource subpaths.")

    # Reject Windows drive letters, UNC paths, or absolute paths
    if subpath.startswith("/") or subpath.startswith("\\") or (len(subpath) > 1 and subpath[1] == ":"):
        raise ValueError(f"Absolute resource subpaths prohibited: '{subpath}'")

    normalized = subpath.replace("\\", "/").strip("/")
    parts = [p for p in normalized.split("/") if p]
    if not parts:
        return []

    for part in parts:
        if part in ("..", ".", ""):
            raise ValueError(f"Directory traversal component '{part}' prohibited in '{subpath}'")

    if parts[0] not in APPROVED_RESOURCE_ROOTS and parts != ["build_metadata.json"]:
        raise ValueError(
            f"Unapproved resource root '{parts[0]}'. Must be one of {sorted(APPROVED_RESOURCE_ROOTS)}"
        )

    return parts


def get_resource_traversable(subpath: str) -> Any:
    """
    Retrieves the Traversable object for a validated packaged resource subpath.
    Rejects path traversal or unapproved roots.
    """
    parts = validate_resource_subpath(subpath)
    trav = resources.files("infraflow.resources")
    curr = trav
    for part in parts:
        curr = curr.joinpath(part)
    return curr


def _copy_traversable_tree(trav_node: Any, dest_dir: Path) -> None:
    """
    Recursively materializes a Traversable directory hierarchy to the filesystem.
    Uses only Python 3.10-compatible Traversable APIs (iterdir, is_file, is_dir, open).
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


def get_platform_build_sha() -> Optional[str]:
    """
    Discovers the verified 40-character commit SHA from environment, active git
    repository HEAD, or packaged build metadata.
    Precedence:
    1. Explicit valid INFRAFLOW_BUILD_SHA or INFRAFLOW_PLATFORM_SHA environment variables.
    2. Current Git HEAD when running in an actual source checkout.
    3. Existing verified build_metadata.json when running from packaged distribution without Git.
    4. None if no verified SHA exists.
    Never returns an unverified candidate SHA or hardcoded fallback.
    """
    # 1. Explicit environment variable override
    env_sha = os.environ.get("INFRAFLOW_BUILD_SHA") or os.environ.get("INFRAFLOW_PLATFORM_SHA")
    if is_valid_hex_sha(env_sha):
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
                    if is_valid_hex_sha(sha):
                        return sha
            except Exception:
                pass

    # 3. Read packaged build metadata (e.g. installed wheel or sdist)
    try:
        meta_trav = resources.files("infraflow.resources").joinpath("build_metadata.json")
        if meta_trav.is_file():
            meta = json.loads(meta_trav.read_text(encoding="utf-8"))
            sha = meta.get("platform_sha") or meta.get("git_commit")
            if is_valid_hex_sha(sha):
                return sha.strip().lower()
    except Exception:
        pass

    return None


def get_resource_tree_digest(root_name: str) -> str:
    """Computes a deterministic content digest for a packaged traversable root."""
    hasher = hashlib.sha256()
    try:
        root_trav = resources.files("infraflow.resources").joinpath(root_name)
        def _hash_node(node):
            if node.is_file():
                hasher.update(node.name.encode("utf-8"))
                hasher.update(node.read_bytes())
            elif node.is_dir():
                for child in sorted(node.iterdir(), key=lambda c: c.name):
                    if not child.name.startswith(".") and child.name != "__pycache__":
                        _hash_node(child)
        _hash_node(root_trav)
        return hasher.hexdigest()[:16]
    except Exception:
        return "default"


def get_resource_cache_identity(root_name: str) -> str:
    """
    Derives the unique cache identity incorporating the package version and
    either the verified build SHA or deterministic resource content digest.
    Guarantees cache invalidation when a new build with the same version is installed.
    """
    sha = get_platform_build_sha()
    if sha:
        return f"{PLATFORM_VERSION}-{sha}"
    digest = get_resource_tree_digest(root_name)
    return f"{PLATFORM_VERSION}-digest-{digest}"


def materialize_resource_directory(subpath: str) -> Path:
    """
    Ensures a packaged resource directory is materialized onto the local filesystem.
    Returns the absolute pathlib.Path to the materialized directory.
    Uses atomic directory staging, restrictive permissions, and build-identity markers.
    """
    parts = validate_resource_subpath(subpath)
    if not parts or parts[0] not in APPROVED_RESOURCE_ROOTS:
        raise ValueError(f"Unapproved or invalid resource subpath: '{subpath}'")

    root_name = parts[0]
    normalized = "/".join(parts)

    # 1. If in source checkout, return authoritative repository directory directly
    if is_source_checkout():
        source_root = get_source_repo_root()
        if source_root is not None:
            source_dir = source_root / normalized
            if source_dir.is_dir():
                return source_dir

    # 2. Materialize from packaged resources into build-identity keyed user cache
    cache_id = get_resource_cache_identity(root_name)
    cache_base = get_user_cache_dir() / cache_id
    target_dir = cache_base / normalized
    marker_file = target_dir / ".infraflow_cache_marker.json"

    # Fast-path: cached, verified, and matching current build identity
    if marker_file.is_file():
        try:
            marker_data = json.loads(marker_file.read_text(encoding="utf-8"))
            if (
                marker_data.get("version") == PLATFORM_VERSION
                and marker_data.get("cache_id") == cache_id
                and marker_data.get("subpath") == normalized
            ):
                return target_dir
        except Exception:
            pass

    # Resolve traversable root
    trav = get_resource_traversable(normalized)

    # Atomic write through staging directory
    cache_base.mkdir(parents=True, exist_ok=True)
    staging_dir = cache_base / f".staging_{root_name}_{os.getpid()}_{time.time_ns()}"
    if staging_dir.exists():
        shutil.rmtree(staging_dir, ignore_errors=True)

    try:
        _copy_traversable_tree(trav, staging_dir)
        marker_data = {
            "version": PLATFORM_VERSION,
            "cache_id": cache_id,
            "subpath": normalized,
            "created_at": time.time(),
        }
        (staging_dir / ".infraflow_cache_marker.json").write_text(
            json.dumps(marker_data, indent=2) + "\n",
            encoding="utf-8"
        )

        # Atomic replace or rename
        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        staging_dir.rename(target_dir)

        # Apply restrictive permissions
        if hasattr(os, "chmod"):
            try:
                os.chmod(target_dir, 0o700)
            except Exception:
                pass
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
    Enforces strict security restrictions:
    - Only approved script filenames in APPROVED_SCRIPTS are accepted.
    - Path traversal, directory separators, null bytes, and absolute paths are rejected.
    - Symlinks and non-regular files are rejected.
    - Paths must resolve strictly within the approved scripts directory.
    """
    if not isinstance(script_name, str):
        raise ValueError("Script name must be a string.")
    if "\0" in script_name or "/" in script_name or "\\" in script_name or ".." in script_name:
        raise ValueError(f"Path traversal or directory separators prohibited in script name: '{script_name}'")

    if script_name not in APPROVED_SCRIPTS:
        raise ValueError(
            f"Unapproved script '{script_name}'. Must be one of approved platform scripts: "
            f"{sorted(APPROVED_SCRIPTS)}"
        )

    scripts_dir = get_scripts_dir()
    candidate_path = scripts_dir / script_name

    # Check candidate path for symlink status before resolving
    if candidate_path.is_symlink():
        raise PermissionError(f"Symlinks are prohibited for platform scripts: {candidate_path}")

    real_scripts_dir = scripts_dir.resolve()
    script_path = candidate_path.resolve()

    if not script_path.is_relative_to(real_scripts_dir):
        raise PermissionError(f"Script path escaped approved scripts directory: {script_path}")

    if script_path.is_symlink():
        raise PermissionError(f"Symlinks are prohibited for platform scripts: {script_path}")

    if not script_path.is_file():
        raise FileNotFoundError(f"Underlying platform script not found: {script_path}")

    mod_name = module_name or script_name.replace("-", "_").replace(".py", "")
    spec = importlib.util.spec_from_file_location(mod_name, str(script_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module spec for {script_path}")

    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
