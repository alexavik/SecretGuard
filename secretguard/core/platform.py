"""Cross-platform OS, architecture, and terminal compatibility helpers."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import platform
import sys

import colorama


@dataclass(frozen=True)
class PlatformInfo:
    """Detected runtime OS, architecture, and environment profile."""

    os_family: str  # "termux", "windows", "linux", "macos", "other"
    system: str
    release: str
    machine: str
    python_version: str
    is_termux: bool
    is_windows: bool
    is_linux: bool


def detect_platform() -> PlatformInfo:
    """Detect the current operating system, architecture, and Termux environment."""
    system = platform.system()
    machine = platform.machine()
    prefix = os.environ.get("PREFIX", "")
    termux_env = (
        "TERMUX_VERSION" in os.environ
        or "com.termux" in prefix
        or "ai.antigem" in prefix
        or Path("/data/data/com.termux").exists()
    )

    is_windows = system.lower() == "windows"
    is_linux = system.lower() == "linux"
    if termux_env:
        os_family = "termux"
    elif is_windows:
        os_family = "windows"
    elif system.lower() == "darwin":
        os_family = "macos"
    elif is_linux:
        os_family = "linux"
    else:
        os_family = system.lower() or "unknown"

    return PlatformInfo(
        os_family=os_family,
        system=system,
        release=platform.release(),
        machine=machine,
        python_version=sys.version.split()[0],
        is_termux=termux_env,
        is_windows=is_windows,
        is_linux=is_linux,
    )


def init_cross_platform_terminal() -> None:
    """Ensure ANSI colors and UTF-8 streams work reliably on Windows, Linux, and Termux."""
    try:
        colorama.just_fix_windows_console()
    except Exception:
        pass
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def normalize_finding_path(path_value: str) -> str:
    """Normalize finding paths to forward-slash POSIX notation across OSes."""
    return path_value.replace("\\", "/")
