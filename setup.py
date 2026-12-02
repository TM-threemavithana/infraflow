#!/usr/bin/env python3
"""
InfraFlow packaging script with dynamic resource packaging.

Packages canonical platform assets (scripts, policies, configuration, templates)
into the infraflow.resources package namespace during wheel creation, ensuring
standalone CLI functionality without source code duplication in git.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

# Support modern PEP 639 SPDX license string across older setuptools versions
try:
    import setuptools.config.pyprojecttoml as _pt
    if hasattr(_pt, "load_file"):
        _orig_load_file = _pt.load_file

        def _patched_load_file(filepath):
            data = _orig_load_file(filepath)
            if isinstance(data, dict):
                proj = data.get("project", {})
                if isinstance(proj.get("license"), str):
                    proj["license"] = {"text": proj["license"]}
            return data

        _pt.load_file = _patched_load_file
except Exception:
    pass

from setuptools import setup
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist

REPO_ROOT = Path(__file__).resolve().parent
RE_HEX_40 = re.compile(r"^[0-9a-f]{40}$")


def get_canonical_platform_metadata():
    """Read canonical PLATFORM_VERSION and PLATFORM_CANONICAL_REF from infraflow/constants.py."""
    constants_text = (REPO_ROOT / "infraflow" / "constants.py").read_text(encoding="utf-8")
    ver_match = re.search(r'^PLATFORM_VERSION\s*=\s*"([^"]+)"', constants_text, re.M)
    ref_match = re.search(r'^PLATFORM_CANONICAL_REF\s*=\s*"([^"]+)"', constants_text, re.M)
    if not ver_match or not ref_match:
        raise RuntimeError("Failed to locate PLATFORM_VERSION or PLATFORM_CANONICAL_REF in infraflow/constants.py")
    return ver_match.group(1), ref_match.group(1)


def is_valid_hex_sha(sha: Optional[str]) -> bool:
    """Validates that a string is a strict 40-character hexadecimal SHA."""
    if not sha or not isinstance(sha, str):
        return False
    return bool(RE_HEX_40.match(sha.strip().lower()))


def get_platform_sha() -> Optional[str]:
    """
    Discovers the verified platform commit SHA.
    Precedence:
    1. Explicit valid INFRAFLOW_BUILD_SHA or INFRAFLOW_PLATFORM_SHA environment variables
    2. Current Git HEAD when building from an actual source checkout
    3. Existing verified build_metadata.json when building from an sdist without Git history
    4. None if no verified SHA exists
    Returns None if no verified 40-character SHA is discoverable.
    Never falls back to fleet manifest candidate_sha or a hardcoded stale SHA.
    """
    # 1. Explicit environment variables
    env_sha = os.environ.get("INFRAFLOW_BUILD_SHA") or os.environ.get("INFRAFLOW_PLATFORM_SHA")
    if is_valid_hex_sha(env_sha):
        return env_sha.strip().lower()

    # 2. Active git repository HEAD when building from a source checkout
    try:
        git_res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if git_res.returncode == 0:
            sha = git_res.stdout.strip().lower()
            if is_valid_hex_sha(sha):
                return sha
    except Exception:
        pass

    # 3. Existing build_metadata.json in source tree (preserved in sdist without git)
    meta_path = REPO_ROOT / "infraflow" / "resources" / "build_metadata.json"
    if meta_path.is_file():
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            candidate = data.get("platform_sha") or data.get("git_commit")
            if is_valid_hex_sha(candidate):
                return str(candidate).strip().lower()
        except Exception:
            pass

    return None


def copy_resource_tree(src: Path, dst: Path):
    """Recursively copies src directory to dst, omitting cache and version control directories."""
    if not src.exists():
        return
    dst.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in (".git", ".venv", ".pytest_cache", "__pycache__")]
        rel = Path(root).relative_to(src)
        target_dir = dst / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for f in files:
            if f.endswith(".pyc") or f == ".DS_Store":
                continue
            shutil.copy2(Path(root) / f, target_dir / f)


def sync_resources_into(target_resources_dir: Path):
    """Synchronizes authoritative platform assets into the build resources directory."""
    target_resources_dir.mkdir(parents=True, exist_ok=True)

    # 1. Package init if not present
    init_file = target_resources_dir / "__init__.py"
    src_init = REPO_ROOT / "infraflow" / "resources" / "__init__.py"
    if src_init.is_file():
        shutil.copy2(src_init, init_file)

    # 2. Copy scripts, policies, config, templates
    copy_resource_tree(REPO_ROOT / "scripts", target_resources_dir / "scripts")
    copy_resource_tree(REPO_ROOT / "policies", target_resources_dir / "policies")
    copy_resource_tree(REPO_ROOT / "config", target_resources_dir / "config")
    copy_resource_tree(REPO_ROOT / "templates", target_resources_dir / "templates")

    # 3. Write build metadata
    meta_file = target_resources_dir / "build_metadata.json"
    sha = get_platform_sha()
    platform_version, canonical_ref = get_canonical_platform_metadata()
    meta = {
        "platform_version": platform_version,
        "platform_sha": sha,
        "git_commit": sha,
        "canonical_ref": canonical_ref,
    }
    meta_file.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    # 4. Ensure no __pycache__ exists in resources tree
    for pyc in list(target_resources_dir.rglob("__pycache__")):
        if pyc.is_dir():
            shutil.rmtree(pyc, ignore_errors=True)


def ensure_build_metadata():
    """Ensures build_metadata.json exists and is refreshed with current verified SHA in package resources."""
    res_pycache = REPO_ROOT / "infraflow" / "resources" / "__pycache__"
    if res_pycache.exists():
        shutil.rmtree(res_pycache, ignore_errors=True)

    sha = get_platform_sha()
    if sha:
        platform_version, canonical_ref = get_canonical_platform_metadata()
        res_dir = REPO_ROOT / "infraflow" / "resources"
        res_dir.mkdir(parents=True, exist_ok=True)
        meta_file = res_dir / "build_metadata.json"
        meta = {
            "platform_version": platform_version,
            "platform_sha": sha,
            "git_commit": sha,
            "canonical_ref": canonical_ref,
        }
        meta_file.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


class CustomBuildPy(build_py):
    def run(self):
        ensure_build_metadata()
        super().run()
        build_resources = Path(self.build_lib) / "infraflow" / "resources"
        sync_resources_into(build_resources)


class CustomSdist(sdist):
    def run(self):
        ensure_build_metadata()
        super().run()


if __name__ == "__main__":
    # Standard setup() entrypoint with custom resource synchronization hooks
    setup(
        cmdclass={
            "build_py": CustomBuildPy,
            "sdist": CustomSdist,
        },
    )
