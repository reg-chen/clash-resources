"""Shared persistent diagnostic log location and file-opening policy."""
from __future__ import annotations

import os
import subprocess
import sys
from contextlib import contextmanager
from contextvars import ContextVar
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


_sink = ContextVar("toolkit_log_sink", default=None)


def emit(*values, sep=" ", end="\n", file=None, flush=False):
    """Emit a diagnostic to the current execution's sink, or the CLI stream.

    The scope is thread-local; GUI generation never redirects process-wide IO.
    The print-compatible arguments preserve the existing diagnostic text.
    """
    message = sep.join(str(value) for value in values) + end
    sink = _sink.get()
    if sink is not None:
        sink(message.rstrip("\n"))
    else:
        stream = file if file is not None else sys.stdout
        if stream is not None:
            stream.write(message)
            if flush:
                stream.flush()


@contextmanager
def scope(sink):
    token = _sink.set(sink)
    try:
        yield
    finally:
        _sink.reset(token)


@contextmanager
def capture(name, *, override=None, append=False, on_message=None):
    """Route all toolkit events to one log and optionally a UI callback."""
    with open_log(name, override=override, append=append) as stream:
        def record(message):
            stream.write(str(message)[:4096] + "\n")
            stream.flush()
            if on_message is not None:
                on_message(message)
        with scope(record):
            yield


def run_logged(command, **kwargs):
    """Capture converter diagnostics in the same sink, even in a windowed EXE."""
    def output(result):
        for message in (result.stdout, result.stderr):
            if message:
                for line in message.splitlines():
                    emit(line)
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                errors="replace", **kwargs)
    except subprocess.CalledProcessError as exc:
        output(exc)
        raise
    output(result)
    return result
