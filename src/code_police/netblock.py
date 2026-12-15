"""System-level network block for programs Code Police starts (the app, its setup commands, the scanners).

On macOS, ``sandbox-exec`` applies a kernel sandbox to the whole process tree: no outbound connection except to
this machine (loopback and local sockets), and no DNS lookups. It covers native code (database drivers), child
programs and anything the app does to itself, which a Python-level hook cannot. Elsewhere there is no unprivileged
equivalent: callers fall back to the Python hook and say honestly that the block is partial.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from code_police.paths import atomic_write, ensure_private_dir

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
PROFILE_NAME = "red-solo-local.sb"
PROFILE = """(version 1)
(allow default)
(deny network-outbound)
(allow network-outbound (remote ip "localhost:*"))
(allow network-outbound (remote unix-socket))
(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))
"""

STATUS_SYSTEM = "bloqueada por el sistema: ni la app ni sus procesos pueden conectarse fuera de este equipo"
STATUS_PYTHON_ONLY = ("bloqueo parcial: solo las conexiones hechas desde Python; código nativo (drivers de bases de "
                      "datos) y otros programas sí podrían conectarse fuera de este equipo")
STATUS_NONE = ("sin bloqueo: este sistema no permite bloquear la red de la app; desactiva las integraciones "
               "salientes en los datos de prueba y revisa la configuración antes de arrancarla")
STATUS_ALLOWED = "permitida (--allow-network)"


def available() -> bool:
    return sys.platform == "darwin" and os.access(SANDBOX_EXEC, os.X_OK)


def prefix(folder: Path) -> list[str]:
    """The argv prefix that runs a command with the network block, or [] where the system has none."""
    if not available():
        return []
    profile = ensure_private_dir(folder) / PROFILE_NAME
    atomic_write(profile, PROFILE, mode=0o600)
    return [SANDBOX_EXEC, "-f", str(profile)]
