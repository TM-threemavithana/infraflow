#!/usr/bin/env python3
"""
InfraFlow packaging script with dynamic resource packaging.

Packages canonical platform assets (scripts, policies, configuration, templates)
into the infraflow.resources package namespace during wheel creation, ensuring
standalone CLI functionality without source code duplication in git.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path
from setuptools import setup
from setuptools.command.build_py import build_py
from setuptools.command.sdist import sdist

REPO_ROOT = Path(__file__).resolve().parent
KNOWN_BASE_SHA = "165e03fd0a71c5dda74ea358c7107b268ac61c97"


def get_platform_sha() -> str:
    """Discovers current platform commit SHA from env, git, manifest, or known base."""
    env_sha = os.environ.get("INFRAFLOW_BUILD_SHA") or os.environ.get("INFRAFLOW_PLATFORM_SHA")
    if env_sha and len(env_sha.strip()) == 40:
        return env_sha.strip().lower()

    # Try git rev-parse HEAD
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
            if len(sha) == 40:
                return sha
    except Exception:
        pass

    # Try fleet-manifest.yaml
    manifest_path = REPO_ROOT / "config" / "fleet-manifest.yaml"
    if manifest_path.is_file():
        try:
            import yaml
            data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            cand = data.get("platform", {}).get("candidate_sha")
            if cand and len(str(cand).strip()) == 40:
                return str(cand).strip().lower()
        except Exception:
            pass

    return KNOWN_BASE_SHA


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
    meta = {
        "platform_version": "0.8.0",
        "platform_sha": sha,
        "git_commit": sha,
        "canonical_ref": "TM-threemavithana/infraflow",
    }
    meta_file.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    # 4. Ensure no __pycache__ exists in resources tree
    for pyc in list(target_resources_dir.rglob("__pycache__")):
        if pyc.is_dir():
            shutil.rmtree(pyc, ignore_errors=True)


class CustomBuildPy(build_py):
    def run(self):
        super().run()
        build_resources = Path(self.build_lib) / "infraflow" / "resources"
        sync_resources_into(build_resources)


class CustomSdist(sdist):
    def make_distribution(self):
        super().make_distribution()


if __name__ == "__main__":
    # Standard setup() entrypoint with custom resource synchronization hooks
    setup(
        cmdclass={
            "build_py": CustomBuildPy,
            "sdist": CustomSdist,
        },
    )
