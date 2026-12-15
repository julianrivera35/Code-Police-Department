"""System-level network block for programs Code Police starts (the app, its setup commands, the scanners).

On macOS, ``sandbox-exec`` applies a kernel sandbox to the whole process tree. Nothing may leave this machine,
and inside it only what the run needs:

- **local ports:** only the app's own port and the ones the user approved (``--allow-port``). Other services on
  this machine (the user's real database, a local proxy or tunnel that reaches the internet) are out of reach;
- **Unix sockets:** only inside the run folder. The Docker daemon's socket, for one, would let a program start a
  container with network access and the user's folders mounted;
- **name lookups:** none (the system resolver is a Unix socket outside the run folder).

It covers native code (database drivers), child programs and anything the app does to itself, which a
Python-level hook cannot. Elsewhere there is no unprivileged equivalent: callers fall back to the Python hook and
say honestly that the block is partial.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Iterable

from code_police.paths import atomic_write, ensure_private_dir

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
PROFILE_NAME = "red-solo-local.sb"

STATUS_SYSTEM = "bloqueada por el sistema: ni la app ni sus procesos pueden conectarse fuera de este equipo"
STATUS_PYTHON_ONLY = ("bloqueo parcial: solo las conexiones hechas desde Python; código nativo (drivers de bases de "
                      "datos) y otros programas sí podrían conectarse fuera de este equipo")
STATUS_NONE = ("sin bloqueo: este sistema no permite bloquear la red de la app; desactiva las integraciones "
               "salientes en los datos de prueba y revisa la configuración antes de arrancarla")
STATUS_ALLOWED = "permitida (--allow-network)"


def available() -> bool:
    return sys.platform == "darwin" and os.access(SANDBOX_EXEC, os.X_OK)


def _quoted(path: Path) -> str:
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def profile(ports: Iterable[int] = (), unix_dir: Path | None = None) -> str:
    """The sandbox profile: no outbound traffic except to ``ports`` on loopback and Unix sockets in ``unix_dir``."""
    lines = ["(version 1)", "(allow default)", "(deny network-outbound)"]
    lines += [f'(allow network-outbound (remote ip "localhost:{port}"))' for port in sorted({int(p) for p in ports})]
    if unix_dir is not None:
        # The kernel compares real paths (/private/var, not /var): the folder is resolved first.
        lines.append(f"(allow network-outbound (remote unix-socket (subpath {_quoted(unix_dir.resolve())})))")
    return "\n".join(lines) + "\n"


def prefix(folder: Path, ports: Iterable[int] = (), unix_dir: Path | None = None) -> list[str]:
    """The argv prefix that runs a command with the network block, or [] where the system has none.

    With no ports and no ``unix_dir`` (the scanners), nothing may connect anywhere, not even on this machine.
    """
    if not available():
        return []
    path = ensure_private_dir(folder) / PROFILE_NAME
    atomic_write(path, profile(ports, unix_dir), mode=0o600)
    return [SANDBOX_EXEC, "-f", str(path)]
