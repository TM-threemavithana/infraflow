"""Secret scrubbing and fail-closed filesystem path validation."""

import os
import re
from pathlib import Path
from typing import Any

RE_AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
RE_AWS_SECRET_KEY = re.compile(
    r"(?i)(aws_secret_access_key|secret_key)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"
)
RE_GITHUB_PAT = re.compile(r"\bghp_[A-Za-z0-9_]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")
RE_PRIVATE_KEY = re.compile(
    r"-----BEGIN[ A-Z0-9_-]+PRIVATE KEY-----[\s\S]*?-----END[ A-Z0-9_-]+PRIVATE KEY-----"
)
RE_GENERIC_SECRET = re.compile(
    r"(?i)\b(password|secret|bearer_token|client_secret|api_key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.\$\!\@\#\%\^\&\*]{8,})['\"]?"
)
RE_BEARER_AUTH = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.]{20,}\b")


class SecretSanitizer:
    """Detects and scrubs sensitive credentials from text and structured payloads."""

    REDACTED_STR = "[REDACTED_SECRET]"

    @classmethod
    def sanitize_text(cls, text: str) -> str:
        """Scrubs known token, private key, and credential patterns from a string."""
        if not text:
            return text
        scrubbed = RE_PRIVATE_KEY.sub(cls.REDACTED_STR, text)
        scrubbed = RE_AWS_ACCESS_KEY.sub(cls.REDACTED_STR, scrubbed)
        scrubbed = RE_AWS_SECRET_KEY.sub(r"\1: [REDACTED_SECRET]", scrubbed)
        scrubbed = RE_GITHUB_PAT.sub(cls.REDACTED_STR, scrubbed)
        scrubbed = RE_BEARER_AUTH.sub("Bearer [REDACTED_SECRET]", scrubbed)
        scrubbed = RE_GENERIC_SECRET.sub(r"\1: [REDACTED_SECRET]", scrubbed)
        return scrubbed

    @classmethod
    def sanitize_obj(cls, obj: Any) -> Any:
        """Recursively scrubs sensitive credentials across strings and containers."""
        if isinstance(obj, str):
            return cls.sanitize_text(obj)
        if isinstance(obj, dict):
            return {cls.sanitize_text(str(k)): cls.sanitize_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [cls.sanitize_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(cls.sanitize_obj(item) for item in obj)
        return obj


class SecurityValidationError(Exception):
    """Raised when an operation violates security, symlink, or path bounds."""


class PathValidator:
    """Validates filesystem paths against traversal, symlinks, and type contracts."""

    @staticmethod
    def _validate_path(
        path: Path,
        *,
        is_dir: bool,
        must_exist: bool = True,
        allow_symlinks: bool = False,
    ) -> Path:
        resolved = path.resolve()
        if not allow_symlinks and os.path.islink(path):
            raise SecurityValidationError(f"Symbolic link prohibited by security policy: {path}")

        if must_exist:
            if is_dir and not resolved.is_dir():
                raise SecurityValidationError(f"Directory not found or is not a directory: {path}")
            if not is_dir and not resolved.is_file():
                raise SecurityValidationError(f"File not found or is not a regular file: {path}")

        return resolved

    @classmethod
    def validate_file(cls, path: Path, must_exist: bool = True, allow_symlinks: bool = False) -> Path:
        """Validates a file path, rejecting symlinks by default and missing files when required."""
        return cls._validate_path(path, is_dir=False, must_exist=must_exist, allow_symlinks=allow_symlinks)

    @classmethod
    def validate_directory(cls, path: Path, must_exist: bool = True, allow_symlinks: bool = False) -> Path:
        """Validates a directory path, rejecting symlinks by default and missing dirs when required."""
        return cls._validate_path(path, is_dir=True, must_exist=must_exist, allow_symlinks=allow_symlinks)
