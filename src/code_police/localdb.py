"""A test database (PostgreSQL or MySQL) for the full mode, in Docker, that can reach nothing.

- **No way out.** The database runs on an ``internal`` Docker network: no internet, no DNS, no route to other
  machines. Whatever the project's SQL or the app under test makes it try (``dblink``, ``postgres_fdw``…), it
  cannot leave. Its data lives in memory (tmpfs) and is gone when it stops.
- **Only this computer reaches it**, through a relay (HAProxy, an official image) published on ``127.0.0.1``
  and connected to that network: it forwards to the database and to nothing else.
- **Test credentials**, random on every start. Apps get them with the ``{DATABASE_URL}`` placeholder of
  ``serve`` and ``prepare``, so they never go through the conversation; those commands may reach its port.
- The project's own SQL (a folder of migrations, read from the isolated copy) is applied inside the database,
  already isolated.
- Every container and network carries the project's own id; ``stop`` removes them by their exact names.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from code_police import docker_local
from code_police.docker_local import LABEL, DockerError
from code_police.guard import free_local_port, local_port_answers
from code_police.paths import WINDOWS_SYSTEM_ENV, atomic_write, ensure_private_dir, read_regular, real_subdir, run_dir
from code_police.redact import hide_secret_line, safe_line
from code_police.sandbox import make_sandbox, sandbox_path

STATE_FILE = "base-de-prueba.json"
RELAY_CONFIG = "base-de-prueba-relevo.cfg"
HOME_DIR = "docker-home"
RELAY_IMAGE = "haproxy:3.0-alpine"
USER = "codepolice"
DATABASE = "app"
PULL_TIMEOUT = 1800
READY_TIMEOUT = 120
SQL_TIMEOUT = 900
MAX_SQL_FILE = 20_000_000
MAX_OUTPUT_LINES = 200


class LocalDbError(DockerError):
    pass


@dataclass(frozen=True)
class Engine:
    image: str
    port: int
    data: str  # data folder, in memory
    scheme: str

    def environment(self, password: str) -> dict[str, str]:
        if self.scheme == "postgresql":
            return {"POSTGRES_USER": USER, "POSTGRES_PASSWORD": password, "POSTGRES_DB": DATABASE}
        return {"MYSQL_ROOT_PASSWORD": password, "MYSQL_DATABASE": DATABASE, "MYSQL_USER": USER,
                "MYSQL_PASSWORD": password}

    def client(self, container: str, password: str, *, admin: bool = False, table: bool = False) -> list[str]:
        """``docker exec`` arguments that run SQL from standard input, over TCP inside the container (the server
        the image runs while it initialises listens only on its socket, so a TCP answer means it is ready)."""
        if self.scheme == "postgresql":
            return ["exec", "-i", "-e", f"PGPASSWORD={password}", container, "psql", "-X", "-q", "-v",
                    "ON_ERROR_STOP=1", "-P", "pager=off", "-h", "127.0.0.1", "-U", USER, "-d", DATABASE, "-f", "-"]
        return ["exec", "-i", "-e", f"MYSQL_PWD={password}", container, "mysql", "-h", "127.0.0.1",
                "-u", "root" if admin else USER, *(["-t"] if table else []), DATABASE]


ENGINES = {
    "postgres": Engine("postgres:17-alpine", 5432, "/var/lib/postgresql/data", "postgresql"),
    "mysql": Engine("mysql:8.4", 3306, "/var/lib/mysql", "mysql"),
}


@dataclass
class DbState:
    engine: str
    owner: str  # the project's id, on every container and network
    password: str
    port: int = 0  # on 127.0.0.1, through the relay
    started_at: str = ""
    migrations: list[str] = field(default_factory=list)

    @property
    def container(self) -> str:
        return f"{self.owner}-db"

    @property
    def relay(self) -> str:
        return f"{self.owner}-db-relevo"

    @property
    def internal(self) -> str:
        return f"{self.owner}-db-sin-salida"

    @property
    def bridge(self) -> str:
        return f"{self.owner}-db-puente"

    def url(self, *, hidden: bool = False) -> str:
        secret = "***" if hidden else self.password
        return f"{ENGINES[self.engine].scheme}://{USER}:{secret}@127.0.0.1:{self.port}/{DATABASE}"

    def placeholders(self) -> dict[str, str]:
        """What ``serve`` and ``prepare`` replace in commands and ``--env`` values."""
        return {"DATABASE_URL": self.url(), "DB_HOST": "127.0.0.1", "DB_PORT": str(self.port), "DB_USER": USER,
                "DB_PASSWORD": self.password, "DB_NAME": DATABASE}

    def save(self, base: Path) -> None:
        atomic_write(base / STATE_FILE, json.dumps(asdict(self), indent=2) + "\n")

    @classmethod
    def load(cls, base: Path) -> DbState | None:
        raw = read_regular(base / STATE_FILE, 100_000)
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return cls(**{k: v for k, v in data.items() if k in {f.name for f in fields(cls)}})
        except (ValueError, TypeError):
            return None


def running(project: Path) -> DbState | None:
    """The test database of this run, if one was started (read from its state: no Docker call)."""
    state = DbState.load(run_dir(project))
    return state if state and state.port else None


def _docker_env(project: Path, docker: str) -> dict[str, str]:
    """Docker's environment: a private home (no credentials or plugins of the user's), this machine's engine."""
    home = ensure_private_dir(run_dir(project) / HOME_DIR)
    env = {k: os.environ[k] for k in ("PATH", "LANG", "TZ", *WINDOWS_SYSTEM_ENV) if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), DOCKER_CONFIG=str(home / ".docker"),
               DOCKER_HOST=docker_local.docker_host(docker))
    return env


def _check(proc, what: str) -> None:
    if proc.returncode != 0:
        detail = " ".join(hide_secret_line(safe_line(x, 200)) for x in (proc.stderr or "").splitlines()[-3:])
        raise LocalDbError(f"{what}: {detail or f'código {proc.returncode}'}")


def _pull(docker: str, env: dict[str, str], image: str) -> bool:
    """The image, downloaded only if it is not here yet. True when it was downloaded."""
    if docker_local.run(docker, ["image", "inspect", image], env).returncode == 0:
        return False
    _check(docker_local.run(docker, ["pull", image], env, timeout=PULL_TIMEOUT), f"No se pudo descargar {image}")
    return True


def _sql_files(project: Path, folder: str) -> list[Path]:
    """The project's SQL files in ``folder``, read from the isolated copy, in name order (timestamps first)."""
    sandbox = sandbox_path(project)
    if not sandbox.is_dir():
        sandbox = make_sandbox(project)
    parts = Path(folder.replace("\\", "/")).parts
    found = None if Path(folder).is_absolute() or ".." in parts else real_subdir(sandbox, *parts)
    if found is None:
        raise LocalDbError(f"--migrations {folder[:80]}: tiene que ser una carpeta del proyecto (ruta relativa, sin "
                           "`..` ni enlaces).")
    return sorted((p for p in found.rglob("*.sql") if p.is_file() and not p.is_symlink()),
                  key=lambda p: p.relative_to(found).as_posix())


def _run_sql(docker: str, env: dict[str, str], state: DbState, sql: str, *, admin: bool = False,
             table: bool = False) -> tuple[int, list[str]]:
    engine = ENGINES[state.engine]
    proc = docker_local.run(docker, engine.client(state.container, state.password, admin=admin, table=table), env,
                            timeout=SQL_TIMEOUT, stdin=sql.replace("\r\n", "\n"))
    output = (proc.stdout or "").splitlines() + (proc.stderr or "").splitlines()
    return proc.returncode, [hide_secret_line(safe_line(line, 300)) for line in output]


def _wait_ready(docker: str, env: dict[str, str], state: DbState) -> None:
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        if _run_sql(docker, env, state, "select 1;")[0] == 0:
            return
        time.sleep(1)
    raise LocalDbError(f"La base de prueba no respondió en {READY_TIMEOUT} s.")


def _relay_config(state: DbState) -> str:
    port = ENGINES[state.engine].port
    return (f"defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 1h\n  timeout server 1h\n\n"
            f"frontend db\n  bind :{port}\n  default_backend db\n\n"
            f"backend db\n  server db {state.container}:{port}\n")


def _published(docker: str, env: dict[str, str], container: str) -> list[str]:
    proc = docker_local.run(docker, ["inspect", "--format", "{{json .HostConfig.PortBindings}}", container], env)
    try:
        bindings = json.loads(proc.stdout or "{}") or {}
    except ValueError:
        return ["?"]
    return [b.get("HostIp", "") for items in bindings.values() for b in items or []]


def _start_relay(project: Path, docker: str, env: dict[str, str], state: DbState) -> None:
    """The only way in: HAProxy on 127.0.0.1, on a network of its own plus the database's, forwarding to it."""
    created = docker_local.run(docker, ["network", "create", "--label", f"{LABEL}={state.owner}", state.bridge], env)
    if created.returncode != 0 and "already exists" not in (created.stderr or ""):
        _check(created, "Docker no creó la red del relevo")
    publish = f"127.0.0.1:{state.port}:{ENGINES[state.engine].port}"  # this computer only, said explicitly
    _check(docker_local.run(docker, ["create", "--name", state.relay, "--label", f"{LABEL}={state.owner}",
                                     "--network", state.bridge, "-p", publish, RELAY_IMAGE], env),
           "No se pudo crear el relevo")
    _check(docker_local.run(docker, ["network", "connect", state.internal, state.relay], env),
           "No se pudo conectar el relevo a la base")
    config = run_dir(project) / RELAY_CONFIG
    atomic_write(config, _relay_config(state), mode=0o644)  # read by HAProxy's own user; no secret in it
    _check(docker_local.run(docker, ["cp", str(config), f"{state.relay}:/usr/local/etc/haproxy/haproxy.cfg"], env),
           "No se pudo configurar el relevo")
    _check(docker_local.run(docker, ["start", state.relay], env), "No se pudo arrancar el relevo")
    if _published(docker, env, state.relay) != ["127.0.0.1"]:
        raise LocalDbError("Docker publicó el relevo fuera de 127.0.0.1: se detuvo.")


def _reachable(port: int) -> bool:
    return local_port_answers(port)


def start(project: Path, engine: str, *, migrations: str | None = None) -> dict:
    if engine not in ENGINES:
        raise LocalDbError(f"Motor desconocido: {engine[:20]} (postgres o mysql).")
    project = project.resolve()
    base = run_dir(project)
    if DbState.load(base) is not None:
        raise LocalDbError("Ya hay una base de prueba para este proyecto: `code-police database stop` para empezar "
                           "de nuevo.")
    docker = docker_local.find_docker(project)
    env = _docker_env(project, docker)
    sql_files = _sql_files(project, migrations) if migrations else []
    state = DbState(engine, docker_local.project_id(project), secrets.token_urlsafe(18))
    state.save(base)  # before anything starts: an interrupted start is still cleaned up by `stop`
    try:
        downloaded = [image for image in (ENGINES[engine].image, RELAY_IMAGE) if _pull(docker, env, image)]
        docker_local.internal_network(docker, env, state.internal, state.owner)
        spec = ENGINES[engine]
        settings = [arg for key, value in spec.environment(state.password).items() for arg in ("-e", f"{key}={value}")]
        _check(docker_local.run(docker, ["run", "-d", "--name", state.container, "--label", f"{LABEL}={state.owner}",
                                         "--network", state.internal, "--tmpfs", spec.data, *settings, spec.image],
                                env), "No se pudo arrancar la base de prueba")
        if docker_local.container_networks(docker, env, state.container) != [state.internal]:
            raise LocalDbError("La base de prueba no quedó sola en su red sin salida: se detuvo.")
        _wait_ready(docker, env, state)
        for path in sql_files:
            raw = read_regular(path, MAX_SQL_FILE) or b""
            code, lines = _run_sql(docker, env, state, raw.decode("utf-8", "replace"), admin=True)
            if code != 0:
                raise LocalDbError(f"{path.name} falló en la base de prueba: {' '.join(lines[-3:])}")
            state.migrations.append(path.name)
        state.port = free_local_port()
        _start_relay(project, docker, env, state)
        if docker_local.container_networks(docker, env, state.container) != [state.internal]:
            raise LocalDbError("La base de prueba ganó otra red: se detuvo.")
        if not _reachable(state.port):
            raise LocalDbError("El relevo no responde en 127.0.0.1: se detuvo.")
        state.started_at = time.strftime("%Y-%m-%d %H:%M:%S")
        state.save(base)
    except BaseException:
        try:
            stop(project)
        except DockerError:
            pass
        raise
    return {**info(state), "downloaded": downloaded}


def info(state: DbState) -> dict:
    return {"engine": state.engine, "image": ENGINES[state.engine].image, "address": f"127.0.0.1:{state.port}",
            "user": USER, "database": DATABASE, "url": state.url(hidden=True),
            "migrations_applied": state.migrations, "network": state.internal}


def _ours(docker: str, env: dict[str, str], name: str, owner: str) -> bool:
    proc = docker_local.run(docker, ["inspect", "--format", f'{{{{index .Config.Labels "{LABEL}"}}}}', name], env)
    return proc.returncode == 0 and proc.stdout.strip() == owner


def stop(project: Path) -> bool:
    """Remove the database and its relay (their data was in memory) and their networks, by their exact names."""
    base = run_dir(project)
    state = DbState.load(base)
    if state is None:
        return False
    docker = docker_local.find_docker(project)
    env = _docker_env(project, docker)
    for name in (state.relay, state.container):
        if _ours(docker, env, name, state.owner):
            docker_local.run(docker, ["rm", "-f", name], env, timeout=120)
    for network in (state.bridge, state.internal):
        docker_local.run(docker, ["network", "rm", network], env)
    left = [name for name in (state.relay, state.container) if _ours(docker, env, name, state.owner)]
    if left:
        raise LocalDbError(f"No se pudieron borrar {', '.join(left)}: revísalos con `docker ps -a`.")
    (base / STATE_FILE).unlink(missing_ok=True)
    (base / RELAY_CONFIG).unlink(missing_ok=True)
    return True


def query(project: Path, sql: str) -> list[str]:
    """Run SQL in the test database (as the app's user) and return its output, masked and capped."""
    state = running(project)
    if state is None:
        raise LocalDbError("No hay base de prueba: `code-police database start postgres|mysql`.")
    docker = docker_local.find_docker(project)
    code, lines = _run_sql(docker, _docker_env(project, docker), state, sql, table=True)
    if code != 0:
        raise LocalDbError("La consulta falló: " + " ".join(lines[-3:]))
    return lines[:MAX_OUTPUT_LINES]
