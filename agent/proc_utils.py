"""Windows zero-popup subprocess helpers for ERTech AegisShield endpoint agent."""

from __future__ import annotations

import os
import subprocess
from typing import Any

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _hidden_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    out = dict(kwargs)
    if os.name == "nt":
        existing = int(out.get("creationflags", 0) or 0)
        out["creationflags"] = existing | CREATE_NO_WINDOW
    return out


def run_hidden(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """Run a subprocess without spawning a visible console window on Windows."""
    return subprocess.run(*args, **_hidden_kwargs(kwargs))


def popen_hidden(*args: Any, **kwargs: Any) -> subprocess.Popen[Any]:
    """Spawn a subprocess without a visible console window on Windows."""
    return subprocess.Popen(*args, **_hidden_kwargs(kwargs))
