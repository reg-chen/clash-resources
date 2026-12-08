"""Shared persistent diagnostic log location and file-opening policy."""
from __future__ import annotations

import os
from pathlib import Path

MRS = "local-mrs"
WARP = "warp-generator"


def log_path(name: str) -> Path:
    if name not in (MRS, WARP):
        raise ValueError(f"Unknown toolkit log: {name}")
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    return base / "reg-chen" / "VPN-Network-Toolkit" / "logs" / f"{name}.log"


def open_log(name: str, *, override: Path | None = None, append: bool = False):
    path = override if override is not None else log_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path.open("a" if append else "w", encoding="utf-8")
