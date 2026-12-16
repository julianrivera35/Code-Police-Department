"""Network guard for Python programs Code Police starts (the app, its setup commands), on every system.

A ``sitecustomize.py`` placed first on ``PYTHONPATH`` installs an audit hook, which cannot be removed, in the app,
its seed and migrations, and any Python process they start:

- nothing may leave this machine (connections, datagrams, name lookups);
- on this machine, only the app's own port and the ports the user approved (``--allow-port``): not the user's
  real database, nor a local proxy or tunnel that reaches the internet;
- Unix sockets only inside the run folder (never the Docker daemon's);
- on Windows, no named pipes (Docker Desktop listens on one) and no network shares.

It cannot see native code or programs written in other languages: on macOS the system block (``netblock``)
covers those; elsewhere the block is reported as partial.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable

from code_police import netblock
from code_police.paths import atomic_write, ensure_private_dir

DIR = "netguard"
MARK_VAR = "CODE_POLICE_NETGUARD_MARK"
PORTS_VAR = "CODE_POLICE_NETGUARD_PORTS"
UNIX_VAR = "CODE_POLICE_NETGUARD_UNIX"
LOG_PREFIX = "code-police: bloqueada"

SOURCE = r'''"""Installed by Code Police: nothing may leave this machine, and inside it only what the test needs."""
import ipaddress
import os
import sys

_PORTS = {int(p) for p in os.environ.get("CODE_POLICE_NETGUARD_PORTS", "").split(",") if p.strip().isdigit()}
_UNIX_DIR = os.environ.get("CODE_POLICE_NETGUARD_UNIX", "")


def _text(value):
    return bytes(value).decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else value


def _local(host):
    """The same strict rule as Code Police's own guard: the exact name "localhost" or a literal loopback address.
    Any other name, even one ending in ".localhost", can turn into a DNS query, and a query can carry data out."""
    if host is None:
        return True
    host = str(_text(host)).strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host == "" or host.lower() == "localhost":  # "" is "any local address", never a lookup
        return True
    if "%" in host:
        return False  # IPv6 zone ids
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return False
    return ip.is_loopback


def _inside_run_folder(path):
    path = _text(path)
    if not isinstance(path, str) or not path or path[0] == "\0" or not _UNIX_DIR:
        return False  # Linux abstract sockets have no folder
    real, base = os.path.realpath(path), os.path.realpath(_UNIX_DIR)
    return real == base or real.startswith(base.rstrip(os.sep) + os.sep)


def _windows_network_path(path):
    """A named pipe (Docker Desktop's engine, among others) or a network share."""
    path = _text(path)
    if os.name != "nt" or not isinstance(path, str):
        return False
    p = path.replace("/", "\\").lower()
    if p.startswith("\\\\?\\"):
        return p[4:].startswith("unc\\")  # \\?\C:\... is a local long path; \\?\UNC\server\... is a share
    return p.startswith("\\\\")


def _refuse(what, target, why):
    print(f"code-police: bloqueada {what} hacia {target!r} ({why})", file=sys.stderr, flush=True)
    raise PermissionError(f"Code Police bloqueó {what} hacia {target!r}: {why}")


def _hook(event, args):
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        address = args[1] if len(args) > 1 else None
        if address is None:
            return  # sending on an already-connected socket: its connect was checked
        if isinstance(address, tuple):
            host = address[0] if address else None
            if not _local(host):
                _refuse("una conexión", host, "fuera de este equipo")
            port = address[1] if len(address) > 1 else None
            if port not in _PORTS:
                _refuse("una conexión", f"{host}:{port}", "un servicio de este equipo que no es parte de la prueba")
        elif not _inside_run_folder(address):
            _refuse("una conexión", address, "un socket fuera de la carpeta de la prueba")
    elif event in ("open", "os.listdir", "os.scandir"):
        if args and _windows_network_path(args[0]):
            _refuse("un acceso", args[0], "una tubería o carpeta de red de Windows")
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex"):
        if args and not _local(args[0]):
            _refuse("una resolución de nombre", args[0], "fuera de este equipo")
    elif event == "socket.gethostbyaddr":
        if args and not _local(args[0]):
            _refuse("una resolución inversa", args[0], "fuera de este equipo")
    elif event == "socket.getnameinfo":
        sockaddr = args[0] if args else None
        if isinstance(sockaddr, tuple) and sockaddr and not _local(sockaddr[0]):
            _refuse("una resolución inversa", sockaddr[0], "fuera de este equipo")


sys.addaudithook(_hook)
_mark = os.environ.get("CODE_POLICE_NETGUARD_MARK")
if _mark:
    try:
        open(_mark, "a").close()
    except OSError:
        pass
'''


def _mark(base: Path, run_id: str) -> Path:
    return base / DIR / f"activo-{run_id}"


def environment(base: Path, run_id: str, ports: Iterable[int], pythonpath: str = "") -> dict[str, str]:
    """Variables that load the guard in every Python process of the run, with the ports it may reach."""
    folder = ensure_private_dir(base / DIR)
    atomic_write(folder / "sitecustomize.py", SOURCE, mode=0o600)
    mark = _mark(base, run_id)
    mark.unlink(missing_ok=True)
    return {"PYTHONPATH": os.pathsep.join(p for p in (str(folder), pythonpath) if p),
            MARK_VAR: str(mark),
            PORTS_VAR: ",".join(str(p) for p in sorted({int(p) for p in ports})),
            UNIX_VAR: str(base.resolve())}


def status(base: Path, run_id: str, allowed: bool, system_block: bool) -> str:
    if allowed:
        return netblock.STATUS_ALLOWED
    if system_block:
        return netblock.STATUS_SYSTEM
    if _mark(base, run_id).exists():
        return netblock.STATUS_PYTHON_ONLY
    return netblock.STATUS_NONE
