"""ANSI terminal styling helpers with automatic NO_COLOR and TTY detection."""

import os
import sys


class Color:
    """ANSI color codes with automatic terminal and NO_COLOR detection."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    _enabled = True

    @classmethod
    def configure(cls, enabled: bool) -> None:
        """Enables or disables ANSI color output based on flags, NO_COLOR, and TTY."""
        if not enabled or "NO_COLOR" in os.environ or not sys.stdout.isatty():
            cls._enabled = False
        else:
            cls._enabled = True

    @classmethod
    def style(cls, text: str, *styles: str) -> str:
        """Wraps text in ANSI escape codes when styling is enabled."""
        if not cls._enabled:
            return text
        prefix = "".join(styles)
        return f"{prefix}{text}{cls.RESET}"

    @classmethod
    def green(cls, text: str) -> str:
        """Formats text in bold green."""
        return cls.style(text, cls.GREEN, cls.BOLD)

    @classmethod
    def red(cls, text: str) -> str:
        """Formats text in bold red."""
        return cls.style(text, cls.RED, cls.BOLD)

    @classmethod
    def yellow(cls, text: str) -> str:
        """Formats text in bold yellow."""
        return cls.style(text, cls.YELLOW, cls.BOLD)

    @classmethod
    def cyan(cls, text: str) -> str:
        """Formats text in bold cyan."""
        return cls.style(text, cls.CYAN, cls.BOLD)

    @classmethod
    def bold(cls, text: str) -> str:
        """Formats text in bold."""
        return cls.style(text, cls.BOLD)

    @classmethod
    def dim(cls, text: str) -> str:
        """Formats text in dim style."""
        return cls.style(text, cls.DIM)
