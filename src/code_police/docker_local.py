"""This machine's Docker, as Code Police uses it for the services it starts (Supabase local, test databases).

- Only the Docker of this computer: a local socket or a loopback address, never a remote engine.
- Every name carries the project's own id (``code-police-<hash>``), so nothing of the user's is touched.
- Networks with no way out (``--internal``) are checked, not assumed.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from code_police.guard import LocalOnlyError, check_address
from code_police.paths import find_tool
from code_police.redact import safe_line

PROJECT_PREFIX = "code-police-"
LABEL = "code-police.project"  # on every network and container Code Police creates
TIMEOUT = 60


class DockerError(RuntimeError):
    pass


def project_id(project: Path) -> str:
    """The id Code Police uses for this project's containers and networks: never the user's, the same every run."""
    return PROJECT_PREFIX + hashlib.sha256(str(project.resolve()).encode()).hexdigest()[:12]


def find_docker(project: Path) -> str:
    found = find_tool("docker", project)
    if not found:
        raise DockerError("Docker no está instalado o no está en el PATH (Docker Desktop lo deja en ~/.docker/bin): "
                          "`code-police doctor`.")
    return found


def check_docker_host(host: str) -> str:
    """The Docker endpoint, only if it is this machine's: a local socket or a loopback address."""
    scheme, _, rest = host.partition("://")
    if scheme in ("unix", "npipe"):
        return host
    if scheme == "tcp":
        address = rest.split("/", 1)[0]
        name = address.rsplit(":", 1)[0] if address.count(":") == 1 or address.startswith("[") else address
        try:
            check_address(name)
            return host
        except LocalOnlyError:
            pass
    raise DockerError(f"Docker apunta a otra máquina ({safe_line(scheme, 20)}://…): Code Police solo usa el Docker "
                      "de este equipo.")


def docker_host(docker: str) -> str:
    host = os.environ.get("DOCKER_HOST", "").strip()
    if not host:
        try:
            proc = subprocess.run([docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                                  capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, check=False)
            host = proc.stdout.strip() if proc.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            host = ""
    if not host:
        host = "npipe:////./pipe/docker_engine" if sys.platform == "win32" else "unix:///var/run/docker.sock"
    return check_docker_host(host)


def run(docker: str, args: list[str], env: dict[str, str], timeout: float = TIMEOUT,
        stdin: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([docker, *args], env=env, input=stdin, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout,
                              stdin=None if stdin is not None else subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired:
        raise DockerError("Docker no respondió a tiempo.") from None


def container_networks(docker: str, env: dict[str, str], container: str) -> list[str]:
    proc = run(docker, ["inspect", "--format", "{{json .NetworkSettings.Networks}}", container], env)
    try:
        return sorted(json.loads(proc.stdout or "{}") or {})
    except ValueError:
        return []


def internal_network(docker: str, env: dict[str, str], name: str, owner: str) -> None:
    """Create (or reuse) a network with no route out of Docker, and check it really has none."""
    created = run(docker, ["network", "create", "--internal", "--label", f"{LABEL}={owner}", name], env)
    if created.returncode != 0 and "already exists" not in (created.stderr or ""):
        raise DockerError(f"Docker no creó la red sin salida: {safe_line(created.stderr, 200)}")
    internal = run(docker, ["network", "inspect", "--format", "{{.Internal}}", name], env)
    if internal.stdout.strip() != "true":
        raise DockerError(f"La red {name} existe y tiene salida a internet: no se usa.")
