"""Compatibility layer between `code-police http` (probe.py) and the app lifecycle.

`probe.py` imports ``OUT`` and ``verify_running`` from here. The real work lives
in ``appserver`` (start/stop/verify, clean environment, exact address,
safe kills) and ``sandbox`` (isolated copy outside the project). This module
only adds the checks that ``probe.py`` relies on:

- ``probe.py`` always contacts ``127.0.0.1``. If the app Code Police started
  listens only on another loopback address (for example ``::1``), sending to
  ``127.0.0.1`` could reach a different process on the same port, so the
  request is refused instead.
- ``probe.py`` writes evidence and cookie jars under ``code-police-out/``.
  Before every request the folder and those subfolders are checked to be real
  directories (not symlinks) that are not tracked by git, so a project cannot
  redirect those writes elsewhere.
"""

from __future__ import annotations

from pathlib import Path

from code_police.appserver import ServiceError, ServiceState, is_running, running_apps, start, stop
from code_police.appserver import verify_running as _verify_running
from code_police.paths import OUT_DIR as OUT
from code_police.paths import UnsafePathError, ensure_private_dir, out_dir

PROBE_HOST = "127.0.0.1"
PROBE_SUBDIRS = ("evidence", "sessions")
_target: str | None = None  # the app `code-police http --app NAME` talks to (None: the only one running)


def select_app(name: str | None) -> None:
    """Which app the requests of this process go to, when several are running (probe.py asks for no name)."""
    global _target
    _target = name


def prepare_probe_dirs(project: Path) -> Path:
    """Safe ``code-police-out/`` with real ``evidence/`` and ``sessions/`` folders."""
    try:
        folder = out_dir(project)
        for name in PROBE_SUBDIRS:
            ensure_private_dir(folder / name)
    except UnsafePathError as exc:
        raise ServiceError(str(exc)) from None
    return folder


def verify_running(project: Path) -> ServiceState:
    state = _verify_running(project, _target)
    if state.host != PROBE_HOST:
        raise ServiceError(
            f"La app escucha solo en {state.host}:{state.port}. `code-police http` usa {PROBE_HOST}; "
            "haz que la app escuche en 127.0.0.1 (variable HOST) para poder probarla."
        )
    prepare_probe_dirs(project)
    return state


__all__ = ["OUT", "ServiceError", "ServiceState", "is_running", "prepare_probe_dirs", "running_apps", "select_app",
           "start", "stop", "verify_running"]
