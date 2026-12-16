"""Full mode for Supabase: a local Supabase database started from the isolated copy, and RLS tests against it.

``code-police supabase start`` boots only Postgres (``supabase db start``) for the copy in the run folder, under
its own ``project_id`` and free ports, so it can never reuse or collide with the user's own local Supabase. The
database starts empty; once it is up, its container is moved to a Docker network with no way out (``internal``),
and only then are the project's migrations and seed applied, from inside the container. ``test`` impersonates
``anon`` and a test user inside transactions that are always rolled back, and records, per check, who tried what
on which table and how many rows it touched: never row contents. ``stop`` deletes the containers, their data
volumes and the network.

Guard rails:

- **Only the copy, only this machine.** The CLI runs from an allow-list (``db start``, ``stop``) with
  ``--workdir`` set to the copy; never ``link``, ``push``, ``deploy``, ``--remote``, ``--linked``,
  ``--project-ref`` or ``--db-url``. Docker must be this machine's (a local socket or a loopback address). The
  tests run psql inside the container Code Police started, checked before every run to still be on its network.
- **Clean environment.** The CLI gets a private ``HOME`` and ``SUPABASE_HOME`` (no access token, no keyring),
  no ``SUPABASE_*`` variable from the shell, and telemetry and the update check off.
- **Nothing leaves the machine from the database.** Project SQL never runs while the container has a network:
  the migrations and the seed are applied after it is moved to an ``internal`` Docker network, which has no route
  out (no internet, no DNS) and no published port (not reachable from this machine or the local network either).
  Whatever the SQL does (``pg_net``, ``http``, ``dblink``, foreign servers, ``pg_cron``, dynamic SQL), it cannot
  reach anything. Extensions, foreign servers and scheduled jobs that could call out are listed after the start.
  With the ``http`` extension installed only reads are tested, as before.
- **Own state.** The state file in the run folder records the project id; ``stop`` stops only that id, and only
  if it is the one Code Police derives for this project.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from code_police import supabase, supabase_config
from code_police.appserver import is_running as app_running
from code_police.guard import LocalOnlyError, check_address, free_local_port
from code_police.paths import (
    atomic_write,
    ensure_private_dir,
    find_tool,
    is_link,
    iter_files,
    out_dir,
    read_regular,
    run_dir,
)
from code_police.redact import hide_secret_line, one_line, safe_line
from code_police.sandbox import make_sandbox, sandbox_path

STATE_FILE = "supabase-local.json"
HOME_DIR = "supabase-home"
EVIDENCE_DIR = "evidence"
PROJECT_PREFIX = "code-police-"
NETWORK_PREFIX = "code-police-sin-salida-"  # the internal network the database is moved to
PENDING_DIR = "supabase-pendiente"  # the project's migrations and seed, kept from the CLI until the network is gone
_MIGRATION_NAME = re.compile(r"^\d+_.*\.sql$")  # what the CLI applies: <timestamp>_<name>.sql, in order
_NETWORK_CAPABLE = ("pg_net", "http", "dblink", "postgres_fdw", "pg_cron", "wrappers", "supabase_wrappers")
DB_USER = "postgres"
DB_PASSWORD = "postgres"  # the fixed password of the CLI's local database, never a real one
START_TIMEOUT = 1800  # the first start downloads several GB of images
STOP_TIMEOUT = 300
SQL_TIMEOUT = 900
MAX_TABLES = 80
MAX_SQL_COPY = 20_000_000
USER_A = "c0de0000-0000-4000-8000-00000000000a"
USER_B = "c0de0000-0000-4000-8000-00000000000b"
ALLOWED = (("db", "start"), ("stop",))
FORBIDDEN = ("--remote", "--linked", "--project-ref", "--db-url", "--all", "link", "unlink", "push", "pull", "deploy",
             "login", "secrets", "projects", "branches")
PORT_KEYS = frozenset({"port", "shadow_port", "smtp_port", "pop3_port", "inspector_port", "vector_port"})
_REMOTE_SECTIONS = frozenset({"auth", "remotes", "experimental"})  # auth.email.smtp.port is a real mail server's
# What the CLI may inherit from the agent's shell: no SUPABASE_* (tokens, remote settings), no DOCKER_* but the host.
_INHERITED = ("PATH", "LANG", "LC_ALL", "TZ", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
              "COMSPEC", "PATHEXT", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES",
              "PROGRAMDATA", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS", "USERNAME")
# SQL that reaches other machines from inside the database.
_OUTBOUND = re.compile(r"\bnet\s*\.\s*http_(?:get|post|delete)\b|\bhttp_(?:get|post|put|patch|delete|head|request)"
                       r"\s*\(|\bextensions\s*\.\s*http\s*\(|create\s+extension\s+(?:if\s+not\s+exists\s+)?\"?"
                       r"(?:http|pg_net|dblink|postgres_fdw|mysql_fdw|wrappers)\b|\bcron\s*\.\s*schedule\b|"
                       r"supabase_functions\s*\.\s*http_request|\bdblink(?:_connect|_exec)?\s*\(|create\s+server\b",
                       re.I)


class SupabaseLocalError(RuntimeError):
    pass


@dataclass
class LocalState:
    project_id: str
    workdir: str
    db_port: int
    ports: dict[str, int] = field(default_factory=dict)
    started_at: str = ""
    container: str = ""
    network: str = ""  # the internal network (no way out) the database runs on

    def save(self, base: Path) -> None:
        atomic_write(base / STATE_FILE, json.dumps(asdict(self), indent=2) + "\n")

    @classmethod
    def load(cls, base: Path) -> LocalState | None:
        raw = read_regular(base / STATE_FILE, 100_000)
        if not raw:
            return None
        try:
            data = json.loads(raw)
            known = {f.name for f in fields(cls)}
            return cls(**{k: v for k, v in data.items() if k in known})
        except (ValueError, TypeError):
            raise SupabaseLocalError("El estado del Supabase local está dañado: no se toca nada. Revisa los "
                                     "contenedores con `docker ps` y borra el archivo de estado (`code-police paths`)."
                                     ) from None


def project_id_for(project: Path) -> str:
    """The local project id Code Police uses for this project: never the user's own, the same on every run."""
    return PROJECT_PREFIX + hashlib.sha256(str(project.resolve()).encode()).hexdigest()[:12]


def is_running(project: Path) -> bool:
    return (run_dir(project) / STATE_FILE).is_file()


# ---------------------------------------------------------------- tools, environment, commands

def _tool(name: str, project: Path) -> str:
    found = find_tool(name, project)
    if found:
        return found
    if name == "docker":
        raise SupabaseLocalError("Docker no está instalado o no está en el PATH (Docker Desktop lo deja en "
                                 "~/.docker/bin). Lo necesita el Supabase local: `code-police doctor`.")
    raise SupabaseLocalError("La CLI de Supabase no está instalada: `code-police doctor` dice cómo instalarla.")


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
    raise SupabaseLocalError(f"Docker apunta a otra máquina ({safe_line(scheme, 20)}://…): Code Police solo usa el "
                             "Docker de este equipo.")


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


def cli_env(project: Path, docker: str) -> dict[str, str]:
    """The CLI's environment: private home, no Supabase account, telemetry and update check off, this Docker."""
    home = ensure_private_dir(run_dir(project) / HOME_DIR)
    env = {k: os.environ[k] for k in _INHERITED if k in os.environ}
    env["PATH"] = os.pathsep.join([str(Path(docker).parent), env.get("PATH", "")])  # CLI 3 runs `docker` itself
    env.update(HOME=str(home), USERPROFILE=str(home), SUPABASE_HOME=str(home / ".supabase"),
               SUPABASE_TELEMETRY_DISABLED="1", DO_NOT_TRACK="1", SUPABASE_NO_UPDATE_NOTIFIER="1",
               SUPABASE_NO_KEYRING="1", DOCKER_HOST=docker_host(docker))
    return env


def check_command(args: list[str], workdir: Path, project_id: str) -> None:
    """Only the allowed local commands, on the copy, for Code Police's own project id."""
    words = tuple(args[:2]) if args[:1] == ["db"] else tuple(args[:1])
    if words not in ALLOWED:
        raise SupabaseLocalError(f"Comando de Supabase no permitido: {safe_line(' '.join(args[:2]), 60)}")
    for arg in args:
        if any(arg == bad or arg.startswith(bad + "=") for bad in FORBIDDEN):
            raise SupabaseLocalError(f"Opción de Supabase no permitida: {safe_line(arg, 40)} (solo local).")
    if _option(args, "--workdir") != str(workdir):
        raise SupabaseLocalError("La CLI de Supabase solo se ejecuta sobre la copia aislada (--workdir).")
    if words == ("stop",) and (_option(args, "--project-id") != project_id or "--no-backup" not in args):
        raise SupabaseLocalError("Code Police solo detiene su propio Supabase local, sin guardar sus datos.")


def _option(args: list[str], name: str) -> str | None:
    for i, arg in enumerate(args):
        if arg == name and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith(name + "="):
            return arg.split("=", 1)[1]
    return None


def _run_cli(cli: str, args: list[str], *, workdir: Path, project_id: str, env: dict[str, str],
             timeout: int) -> subprocess.CompletedProcess:
    check_command(args, workdir, project_id)
    try:
        return subprocess.run([cli, *args], cwd=workdir, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired:
        raise SupabaseLocalError(f"`supabase {' '.join(args[:2])}` tardó más de {timeout} s.") from None


def _tail(proc: subprocess.CompletedProcess, lines: int = 12) -> str:
    text = (proc.stdout or "") + (proc.stderr or "")
    shown = [line for line in text.splitlines() if line.strip() and "Pulling fs layer" not in line]
    return "\n".join(hide_secret_line(safe_line(line, 300)) for line in shown[-lines:])


def _docker(docker: str, args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([docker, *args], env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=60, stdin=subprocess.DEVNULL, check=False)
    except subprocess.TimeoutExpired:
        raise SupabaseLocalError("Docker no respondió a tiempo.") from None


def containers(docker: str, env: dict[str, str], project_id: str, every: bool = False) -> list[tuple[str, str]]:
    """``(name, ports)`` of the containers the CLI labelled with this project id."""
    args = ["ps", *(["-a"] if every else []), "--filter", f"label=com.supabase.cli.project={project_id}",
            "--format", "{{.Names}}\t{{.Ports}}"]
    proc = _docker(docker, args, env)
    return [(line.split("\t", 1) + [""])[:2] for line in proc.stdout.splitlines() if line.strip()]


def _volumes(docker: str, env: dict[str, str], project_id: str) -> list[str]:
    proc = _docker(docker, ["volume", "ls", "-q", "--filter", f"label=com.supabase.cli.project={project_id}"], env)
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


# ---------------------------------------------------------------- the copy

def supabase_root(folder: Path) -> Path | None:
    """The folder that holds ``supabase/`` and its config: ``folder`` itself or the shallowest one below it."""
    if supabase_config.find(folder / "supabase"):
        return folder
    best = None
    for path in iter_files(folder, supabase.EXCLUDED_DIRS, max_files=20000):
        if path.parent.name == "supabase" and path.name in supabase_config.NAMES:
            if best is None or len(path.parts) < len(best.parts):
                best = path
    return best.parent.parent if best else None


def copy_sql(source: Path, dest: Path) -> int:
    """The project's SQL under ``supabase/`` (migrations, schemas, seed) into the copy.

    The sandbox leaves out the ``.sql`` files that look like database dumps; here every one is part of the
    definition of the local test database, which only the CLI reads. pgTAP tests (``supabase/tests``) stay out.
    """
    count = 0
    for path in iter_files(source, supabase.EXCLUDED_DIRS):
        if path.suffix.lower() != ".sql":
            continue
        raw = read_regular(path, MAX_SQL_COPY)
        if raw is None:
            continue
        target = dest / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(target, raw)
        count += 1
    return count


def forget_links(workdir: Path) -> None:
    """Remove the CLI's link to a hosted project from the copy (``.supabase/``, ``supabase/.temp``…)."""
    for rel in (".supabase", "supabase/.temp", "supabase/.branches"):
        path = workdir / rel
        if is_link(path) or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)


def outbound_sql(supabase_dir: Path) -> list[str]:
    """``file:line`` of SQL in the copy that would reach other machines from inside the database."""
    found = []
    for path in iter_files(supabase_dir, supabase.EXCLUDED_DIRS):
        if path.suffix.lower() != ".sql":
            continue
        text = (read_regular(path, MAX_SQL_COPY) or b"").decode("utf-8", "replace")
        for m in _OUTBOUND.finditer(text):
            rel = path.relative_to(supabase_dir.parent).as_posix()
            found.append(f"{rel}:{text.count(chr(10), 0, m.start()) + 1} ({' '.join(m.group().split()).lower()})")
    return found


def rewrite_config(supabase_dir: Path, project_id: str, seed: bool = True) -> dict[str, int]:
    """Give the copy's config Code Police's own project id and free ports; returns the ports by setting."""
    path = supabase_config.find(supabase_dir)
    if path is None:
        raise SupabaseLocalError("La copia aislada no tiene la configuración de Supabase.")
    text = (read_regular(path, 2_000_000) or b"").decode("utf-8")
    values: dict[tuple[tuple[str, ...], str], object] = {((), "project_id"): project_id}
    ports: dict[str, int] = {}

    def new_port() -> int:
        while True:
            port = free_local_port()
            if port not in ports.values():
                return port

    for st in supabase_config.settings(text, path.name):
        if st.key in PORT_KEYS and st.section and st.section[0] not in _REMOTE_SECTIONS:
            ports[".".join((*st.section, st.key))] = new_port()
            values[(st.section, st.key)] = ports[".".join((*st.section, st.key))]
    if "db.port" not in ports:
        ports["db.port"] = new_port()
        values[(("db",), "port")] = ports["db.port"]
    if not seed:
        values[(("db", "seed"), "enabled")] = False
    atomic_write(path, supabase_config.set_values(text, path.name, values))
    return ports


def exposed_schemas(workdir: Path) -> list[str]:
    path = supabase_config.find(workdir / "supabase")
    text = (read_regular(path, 2_000_000) or b"").decode("utf-8", "replace") if path else ""
    for st in supabase_config.settings(text, path.name if path else "config.toml"):
        if st.section == ("api",) and st.key == "schemas" and isinstance(st.value, list):
            return sorted({str(v) for v in st.value} - {"graphql_public"}) or ["public"]
    return ["public"]


# ---------------------------------------------------------------- start and stop

def set_aside(supabase_dir: Path, base: Path) -> dict[str, list[Path]]:
    """Move the copy's migrations and seed out of the CLI's sight: it must start an empty database. Returns them
    in the order the CLI would apply them (migrations by file name, then the seed files of ``[db.seed]``)."""
    pending = base / PENDING_DIR
    if pending.exists():
        shutil.rmtree(pending)
    ensure_private_dir(pending / "migrations")
    ensure_private_dir(pending / "seed")
    migrations = []
    folder = supabase_dir / "migrations"
    for path in sorted(folder.iterdir()) if folder.is_dir() and not is_link(folder) else []:
        if path.is_file() and not is_link(path) and _MIGRATION_NAME.match(path.name):
            target = pending / "migrations" / path.name
            path.rename(target)
            migrations.append(target)
    seeds = []
    for number, path in enumerate(_seed_files(supabase_dir), 1):
        target = pending / "seed" / f"{number:03d}-{path.name}"
        path.rename(target)
        seeds.append(target)
    return {"migrations": migrations, "seed": seeds}


def _seed_files(supabase_dir: Path) -> list[Path]:
    """The seed files ``[db.seed] sql_paths`` names (default ``./seed.sql``), relative to ``supabase/``."""
    path = supabase_config.find(supabase_dir)
    text = (read_regular(path, 2_000_000) or b"").decode("utf-8", "replace") if path else ""
    patterns = ["./seed.sql"]
    for st in supabase_config.settings(text, path.name if path else "config.toml"):
        if st.section == ("db", "seed") and st.key == "sql_paths" and isinstance(st.value, list):
            patterns = [str(v) for v in st.value]
    found: list[Path] = []
    base = supabase_dir.resolve()
    for pattern in patterns:
        for match in sorted(supabase_dir.glob(pattern.removeprefix("./"))):
            if (match.is_file() and not is_link(match) and match.resolve().is_relative_to(base)
                    and match not in found):
                found.append(match)
    return found


def _container_networks(docker: str, env: dict[str, str], container: str) -> list[str]:
    proc = _docker(docker, ["inspect", "--format", "{{json .NetworkSettings.Networks}}", container], env)
    try:
        return sorted(json.loads(proc.stdout or "{}") or {})
    except ValueError:
        return []


def isolate(docker: str, env: dict[str, str], container: str, network: str, project_id: str) -> None:
    """Move the database container to an ``internal`` network of its own: no route out, no published port."""
    created = _docker(docker, ["network", "create", "--internal", "--label", f"code-police.project={project_id}",
                               network], env)
    if created.returncode != 0 and "already exists" not in (created.stderr or ""):
        raise SupabaseLocalError(f"Docker no creó la red sin salida: {safe_line(created.stderr, 200)}")
    internal = _docker(docker, ["network", "inspect", "--format", "{{.Internal}}", network], env)
    if internal.stdout.strip() != "true":
        raise SupabaseLocalError(f"La red {network} existe y tiene salida a internet: no se usa.")
    for name in _container_networks(docker, env, container):
        if name != network:
            _docker(docker, ["network", "disconnect", "--force", name, container], env)
    if network not in _container_networks(docker, env, container):
        _docker(docker, ["network", "connect", network, container], env)
    if _container_networks(docker, env, container) != [network]:
        raise SupabaseLocalError("No se pudo dejar la base sin salida a internet: se detuvo.")


def _psql_in(docker: str, container: str, *options: str) -> list[str]:
    """psql inside the database container (its own socket): the port is not reachable once it is isolated."""
    return [docker, "exec", "-i", "-e", f"PGPASSWORD={DB_PASSWORD}", container, "psql", "-X", "-q", "-U", DB_USER,
            "-d", "postgres", *options, "-f", "-"]


def apply_pending(docker: str, env: dict[str, str], container: str, pending: dict[str, list[Path]],
                  seed: bool) -> list[str]:
    """The project's migrations, then its seed, inside the isolated database. Stops at the first error."""
    applied = []
    for path in pending["migrations"] + (pending["seed"] if seed else []):
        sql = (read_regular(path, MAX_SQL_COPY) or b"").decode("utf-8", "replace").replace("\r\n", "\n")
        try:
            proc = subprocess.run(_psql_in(docker, container, "-v", "ON_ERROR_STOP=1"), input=sql, env=env,
                                  capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=SQL_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            raise SupabaseLocalError(f"{path.name} tardó más de {SQL_TIMEOUT} s.") from None
        if proc.returncode != 0:
            detail = " ".join(hide_secret_line(safe_line(x, 200)) for x in proc.stderr.splitlines()[-3:])
            raise SupabaseLocalError(f"{path.name} falló en la base local: {detail}")
        applied.append(path.name)
    return applied


_NETWORK_CAPABLE_SQL = """
select 'CP|ext|' || extname from pg_extension where extname in ({names});
select 'CP|server|' || s.srvname || '|' || w.fdwname
  from pg_foreign_server s join pg_foreign_data_wrapper w on w.oid = s.srvfdw;
select 'CP|cron|' || (xpath('/row/c/text()', query_to_xml('select count(*) as c from cron.job', false, true, '')))[1]
 where to_regclass('cron.job') is not null;
"""


def network_capable(docker: str, env: dict[str, str], container: str) -> dict:
    """What in the database could call other machines (it cannot now: the network has no way out)."""
    names = ", ".join(quote_literal(n) for n in _NETWORK_CAPABLE)
    lines = run_sql(_psql_in(docker, container, "-At", "-v", "ON_ERROR_STOP=0"), env,
                    _NETWORK_CAPABLE_SQL.format(names=names))
    found: dict = {"extensions": [], "foreign_servers": [], "cron_jobs": 0}
    for line in lines:
        kind, _, rest = line[3:].partition("|")
        if kind == "ext":
            found["extensions"].append(rest)
        elif kind == "server":
            found["foreign_servers"].append(one_line(rest, 120))
        elif kind == "cron" and rest.isdigit():
            found["cron_jobs"] = int(rest)
    return found


def start(project: Path, *, seed: bool = True) -> dict:
    project = project.resolve()
    base = run_dir(project)
    if LocalState.load(base) is not None:
        raise SupabaseLocalError("Ya hay un Supabase local de Code Police para este proyecto: usa `code-police "
                                 "supabase test`, o `code-police supabase stop` para empezar de nuevo.")
    cli, docker = _tool("supabase", project), _tool("docker", project)
    env = cli_env(project, docker)
    source = supabase_root(project)
    if source is None:
        raise SupabaseLocalError("El proyecto no tiene supabase/config.toml (ni config.jsonc): no usa la CLI de "
                                 "Supabase, así que no hay un Supabase local que arrancar.")
    sandbox = sandbox_path(project)
    if not sandbox.is_dir():
        make_sandbox(project, app_running=app_running(project))
    workdir = sandbox / source.relative_to(project)
    if supabase_config.find(workdir / "supabase") is None:
        raise SupabaseLocalError("La copia aislada no tiene la configuración de Supabase (la copia omite archivos "
                                 "con contraseñas o claves). Revisa `code-police sandbox`.")
    forget_links(workdir)
    copied = copy_sql(source / "supabase", workdir / "supabase")
    outbound = outbound_sql(workdir / "supabase")  # reported; the network is what stops it
    project_id = project_id_for(project)
    pending = set_aside(workdir / "supabase", base)
    ports = rewrite_config(workdir / "supabase", project_id, seed=False)  # the CLI starts it empty
    state = LocalState(project_id, str(workdir), ports["db.port"], ports, time.strftime("%Y-%m-%d %H:%M:%S"),
                       network=NETWORK_PREFIX + project_id)
    state.save(base)  # before starting: an interrupted start is still stopped by `stop`
    try:
        proc = _run_cli(cli, ["db", "start", "--workdir", str(workdir)], workdir=workdir, project_id=project_id,
                        env=env, timeout=START_TIMEOUT)
        if proc.returncode != 0:
            raise SupabaseLocalError(f"`supabase db start` falló (código {proc.returncode}):\n{_tail(proc)}")
        running = containers(docker, env, project_id)
        db = next((name for name, ports_text in running if name == f"supabase_db_{project_id}"
                   and f":{state.db_port}->" in ports_text), None)
        if db is None:
            raise SupabaseLocalError("La CLI terminó, pero no se ve el contenedor de la base en el puerto esperado.")
        state.container = db
        state.save(base)
        isolate(docker, env, db, state.network, project_id)
        applied = apply_pending(docker, env, db, pending, seed)
        capable = network_capable(docker, env, db)
    except BaseException:
        try:
            stop(project)
        except SupabaseLocalError:
            pass
        raise
    return {"project_id": project_id, "workdir": str(workdir), "container": db, "network": state.network,
            "sql_files_copied": copied, "migrations_applied": len(pending["migrations"]),
            "seed_files_applied": len(applied) - len(pending["migrations"]), "seed": seed,
            "outbound_sql": outbound, "network_capable": capable}


def stop(project: Path) -> bool:
    """Stop and delete Code Police's local Supabase for this project (containers, data, its network)."""
    project = project.resolve()
    base = run_dir(project)
    state = LocalState.load(base)
    if state is None:
        return False
    expected = project_id_for(project)
    if state.project_id != expected:
        (base / STATE_FILE).unlink(missing_ok=True)
        raise SupabaseLocalError("El estado del Supabase local no es de este proyecto: no se detuvo nada y se "
                                 "borró ese estado.")
    cli, docker = _tool("supabase", project), _tool("docker", project)
    env = cli_env(project, docker)
    empty = ensure_private_dir(base / HOME_DIR / "vacia")  # stop needs no config: never the (maybe newer) copy
    proc = _run_cli(cli, ["stop", "--project-id", expected, "--no-backup", "--workdir", str(empty)], workdir=empty,
                    project_id=expected, env=env, timeout=STOP_TIMEOUT)
    network = NETWORK_PREFIX + expected  # only Code Police's own network, by its exact name
    if network in _networks(docker, env, expected):
        _docker(docker, ["network", "rm", network], env)
    left = ([name for name, _ in containers(docker, env, expected, every=True)] + _volumes(docker, env, expected)
            + _networks(docker, env, expected))
    if proc.returncode != 0 or left:
        raise SupabaseLocalError(f"No se pudo detener del todo el Supabase local ({', '.join(left) or 'sin detalle'})"
                                 f":\n{_tail(proc)}")
    (base / STATE_FILE).unlink(missing_ok=True)
    shutil.rmtree(base / PENDING_DIR, ignore_errors=True)
    return True


def _networks(docker: str, env: dict[str, str], project_id: str) -> list[str]:
    """This project's Docker networks: the CLI's and Code Police's internal one."""
    proc = _docker(docker, ["network", "ls", "--format", "{{.Name}}"], env)
    names = {f"supabase_network_{project_id}", NETWORK_PREFIX + project_id}
    return [line.strip() for line in proc.stdout.splitlines() if line.strip() in names]


# ---------------------------------------------------------------- SQL

def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def quote_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def discovery_sql(schemas: list[str]) -> str:
    """What the tests need to know, read as ``postgres``: tables and views, their columns, policies and grants;
    SECURITY DEFINER functions anon can run; buckets; whether the ``http`` extension exists."""
    names = "array[" + ", ".join(quote_literal(s) for s in schemas) + "]::text[]"
    grants = ", ".join(f"'{role}', json_build_object(" + ", ".join(
        f"'{op}', has_table_privilege('{role}', c.oid, '{op}')" for op in ("select", "insert", "update", "delete"))
        + ")" for role in ("anon", "authenticated"))
    return f"""select 'CP|meta|' || json_build_object('http', exists(select 1 from pg_extension where extname = 'http'),
  'auth_users', to_regclass('auth.users') is not null)::text;
select 'CP|table|' || json_build_object('schema', n.nspname, 'name', c.relname, 'kind', c.relkind::text,
  'rls', c.relrowsecurity,
  'columns', coalesce((select json_agg(a.attname order by a.attnum) from pg_attribute a where a.attrelid = c.oid
    and a.attnum > 0 and not a.attisdropped and a.attgenerated = '' and a.attidentity <> 'a'), '[]'::json),
  'policies', coalesce((select json_agg(json_build_object('cmd', p.polcmd::text, 'using', pg_get_expr(p.polqual,
    p.polrelid), 'check', pg_get_expr(p.polwithcheck, p.polrelid))) from pg_policy p where p.polrelid = c.oid),
    '[]'::json),
  'grants', json_build_object({grants}))::text
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p', 'v', 'm') and (n.nspname = any({names}) or (n.nspname = 'storage' and c.relname =
  'objects')) order by n.nspname, c.relname;
select 'CP|function|' || json_build_object('schema', n.nspname, 'name', p.proname)::text
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = any({names}) and p.prokind = 'f' and p.prosecdef and p.prorettype <> 'trigger'::regtype
  and has_function_privilege('anon', p.oid, 'execute') order by 1;
select 'CP|bucket|' || json_build_object('id', id, 'public', public)::text from storage.buckets order by id;
"""


_UID = r"(?:\(\s*select\s+auth\.uid\(\)(?:\s+as\s+\w+)?\s*\)|auth\.uid\(\))"
_OWNER = (re.compile(_UID + r"\s*=\s*\"?([A-Za-z_]\w*)\"?", re.I), re.compile(r"\"?([A-Za-z_]\w*)\"?\s*=\s*" + _UID,
                                                                              re.I))
_OWNER_NAMES = ("user_id", "owner_id", "owner", "created_by", "author_id", "profile_id")


def owner_column(policies: list[dict], columns: list[str]) -> str | None:
    """The column that holds the row's owner: compared with ``auth.uid()`` in a policy, else a usual name."""
    for policy in policies:
        for expr in (policy.get("using"), policy.get("check")):
            for regex in _OWNER:
                m = regex.search(expr or "")
                if m and m.group(1) in columns and m.group(1) not in ("auth", "select"):
                    return m.group(1)
    return next((name for name in _OWNER_NAMES if name in columns), None)


@dataclass(frozen=True)
class Check:
    number: int
    table: str  # schema-qualified, as shown
    identity: str  # anon or user_a
    op: str  # select, insert, update, delete


_IDENTITIES = {
    "anon": ("anon", {"role": "anon"}),
    "user_a": ("authenticated", {"sub": USER_A, "role": "authenticated", "aud": "authenticated",
                                 "email": "code-police-a@example.test"}),
}


def check_sql(check: Check, table: dict, *, owner: str | None, can_write: bool, auth_users: bool, tag: str) -> str:
    """One check in its own transaction, always rolled back. As ``postgres``: the two test users and, when the
    table allows it, one row owned by user B; then the identity's role and JWT claims, and the operation, whose
    result (or SQLSTATE) is kept in a setting and printed as ``CP|number|…``."""
    q = f"{quote_ident(table['schema'])}.{quote_ident(table['name'])}"
    role, claims = _IDENTITIES[check.identity]
    others = f"{quote_ident(owner)}::text is distinct from {quote_literal(USER_A)}" if owner else "true"
    if check.identity == "anon":
        others = "true"
    lines = ["begin;"]
    if auth_users:
        lines.append(f"do {tag} begin insert into auth.users (id, aud, role, email) values ({quote_literal(USER_A)}, "
                     f"'authenticated', 'authenticated', 'code-police-a@example.test'), ({quote_literal(USER_B)}, "
                     "'authenticated', 'authenticated', 'code-police-b@example.test') on conflict (id) do nothing; "
                     f"exception when others then null; end {tag};")
    plant = (f"insert into {q} ({quote_ident(owner)}) values ({quote_literal(USER_B)})" if owner
             else f"insert into {q} default values")
    lines.append(f"do {tag} begin "
                 + (f"begin {plant}; perform set_config('cp.planted', '1', true); exception when others then null; "
                    "end; " if can_write and table["kind"] in ("r", "p") else "")
                 + f"perform set_config('cp.total', (select count(*) from {q})::text, true); "
                 f"exception when others then null; end {tag};")
    lines.append(f"set local role {role};")
    lines.append(f"set local request.jwt.claims to {quote_literal(json.dumps(claims))};")
    if "sub" in claims:
        lines.append(f"set local request.jwt.claim.sub to {quote_literal(claims['sub'])};")
    lines.append(f"set local request.jwt.claim.role to {quote_literal(claims['role'])};")
    column = quote_ident(owner or (table["columns"] or [""])[0])
    body = {
        "select": f"select count(*), count(*) filter (where {others}) into n, m from {q};",
        "update": f"with u as (update {q} set {column} = {column} where {others} returning 1) "
                  "select count(*) into n from u; m := n;",
        "delete": f"with d as (delete from {q} where {others} returning 1) select count(*) into n from d; m := n;",
        "insert": (f"insert into {q} ({quote_ident(owner)}) values ({quote_literal(USER_B)}); n := 1; m := 1;"
                   if owner and check.identity != "anon" else f"insert into {q} default values; n := 1; m := 0;"),
    }[check.op]
    lines.append(f"do {tag} declare n bigint; m bigint; begin {body} "
                 "perform set_config('cp.result', format('ok|%s|%s', n, m), true); "
                 "exception when others then perform set_config('cp.result', format('error|%s|%s', sqlstate, "
                 f"replace(sqlerrm, chr(10), ' ')), true); end {tag};")
    lines.append(f"select 'CP|{check.number}|' || coalesce(current_setting('cp.total', true), '?') || '|' || "
                 "coalesce(current_setting('cp.planted', true), '0') || '|' || "
                 "coalesce(current_setting('cp.result', true), 'none');")
    lines.append("rollback;")
    return "\n".join(lines)


_DATA_ERRORS = ("23", "22")  # integrity and data errors: the permission and RLS checks had already passed


def outcome(op: str, raw: str) -> dict:
    """``ok|n|m`` or ``error|SQLSTATE|message`` -> status, rows, rows of others and a masked message."""
    kind, _, rest = raw.partition("|")
    if kind == "ok":
        n, _, m = rest.partition("|")
        rows, others = int(n or 0), int(m or 0)
        status = "allowed" if op == "insert" or rows else "no_rows"
        return {"status": status, "rows": rows, "others": others}
    sqlstate, _, message = rest.partition("|")
    if sqlstate == "42501":
        status = "denied_rls" if "row-level security" in message else "denied_grant"
    elif sqlstate[:2] in _DATA_ERRORS:
        status = "allowed_data_error"
    else:
        status = "error"
    return {"status": status, "sqlstate": safe_line(sqlstate, 10), "message": safe_line(message, 200)}


_LABELS = {"select": "leer", "update": "cambiar", "delete": "borrar", "insert": "crear"}


def _shown(op: str, result: dict) -> str:
    status = result["status"]
    if status == "allowed":
        if op == "insert":
            return "sí"
        extra = f" ({result['others']} de otros)" if result.get("others") and result["others"] != result["rows"] \
            else ""
        return f"{result['rows']}{extra}"
    return {"no_rows": "0", "denied_rls": "no (RLS)", "denied_grant": "no (permisos)",
            "allowed_data_error": "sí (falló por datos)", "skipped": "no probado",
            "missing": "sin resultado"}.get(status, f"error {result.get('sqlstate', '')}")


def exposures(checks: list[dict]) -> list[str]:
    """What the checks prove, in plain words: the evidence of a confirmed-by-exploit finding."""
    found = []
    for c in checks:
        status, op, rows, others = c["status"], c["op"], c.get("rows", 0), c.get("others", 0)
        who = "anon (sin cuenta)" if c["identity"] == "anon" else "un usuario con sesión"
        if c["identity"] == "anon":
            if op == "insert" and status in ("allowed", "allowed_data_error"):
                found.append(f"{who} puede crear filas")
            elif op != "insert" and status == "allowed" and rows:
                found.append(f"{who} puede {_LABELS[op]} {rows} filas")
        elif op == "insert" and status in ("allowed", "allowed_data_error") and c.get("owner_tested"):
            found.append(f"{who} crea filas a nombre de otro usuario")
        elif op != "insert" and status == "allowed" and others:
            found.append(f"{who} puede {_LABELS[op]} {others} filas de otros usuarios")
    return found


# ---------------------------------------------------------------- the tests

def _psql(project: Path, state: LocalState, docker: str, env: dict[str, str]) -> tuple[list[str], dict[str, str]]:
    """psql inside Code Police's own database container, checked to still be on its network with no way out."""
    names = [name for name, _ in containers(docker, env, state.project_id)]
    if state.container not in names or _container_networks(docker, env, state.container) != [state.network]:
        raise SupabaseLocalError("El Supabase local de Code Police no está corriendo, o ya no está en su red sin "
                                 "salida: `code-police supabase stop` y luego `start`.")
    return _psql_in(docker, state.container, "-At", "-v", "ON_ERROR_STOP=0"), env


def run_sql(command: list[str], env: dict[str, str], sql: str) -> list[str]:
    try:
        proc = subprocess.run(command, input=sql, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=SQL_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        raise SupabaseLocalError(f"Las pruebas tardaron más de {SQL_TIMEOUT} s.") from None
    lines = [line for line in proc.stdout.splitlines() if line.startswith("CP|")]
    if not lines and proc.returncode != 0:
        raise SupabaseLocalError("psql falló: " + " ".join(safe_line(x, 200) for x in proc.stderr.splitlines()[-3:]))
    return lines


def _parse_discovery(lines: list[str]) -> dict:
    found = {"meta": {}, "table": [], "function": [], "bucket": []}
    for line in lines:
        _, kind, payload = line.split("|", 2)
        try:
            value = json.loads(payload)
        except ValueError:
            continue
        if kind == "meta":
            found["meta"] = value
        elif kind in found:
            found[kind].append(value)
    return found


def run_tests(project: Path, *, tables: list[str] | None = None, from_static: bool = False) -> dict:
    project = project.resolve()
    base = run_dir(project)
    state = LocalState.load(base)
    if state is None:
        raise SupabaseLocalError("No hay un Supabase local de Code Police: arráncalo con `code-police supabase start`.")
    if state.project_id != project_id_for(project):
        raise SupabaseLocalError("El estado del Supabase local no es de este proyecto: no se prueba nada.")
    docker = _tool("docker", project)
    env = cli_env(project, docker)
    command, psql_env = _psql(project, state, docker, env)
    found = _parse_discovery(run_sql(command, psql_env, discovery_sql(exposed_schemas(Path(state.workdir)))))
    static = _static_targets(project)
    selected = _select(found["table"], tables, static if from_static else None)
    can_write = not found["meta"].get("http", False)
    tag = f"$cp{secrets.token_hex(4)}$"  # no project name can close it early
    plan, scripts = [], []
    for table in selected[:MAX_TABLES]:
        owner = owner_column(table.get("policies") or [], table.get("columns") or [])
        ops = ("select", "insert", "update", "delete") if table["kind"] in ("r", "p") else ("select",)
        for identity in ("anon", "user_a"):
            for op in ops:
                check = Check(len(plan) + 1, f"{table['schema']}.{table['name']}", identity, op)
                runs = op == "select" or (can_write and (op != "update" or bool(owner or table["columns"])))
                plan.append((check, table, owner, runs))
                if runs:
                    scripts.append(check_sql(check, table, owner=owner, can_write=can_write,
                                             auth_users=bool(found["meta"].get("auth_users")), tag=tag))
    results = {}
    if scripts:
        for line in run_sql(command, psql_env, "\n".join(scripts) + "\n"):
            parts = line.split("|", 4)
            if len(parts) == 5 and parts[1].isdigit():
                results[int(parts[1])] = parts[2:]
    report = _report(plan, results, static)
    data = {
        "note": ("Pruebas contra el Supabase local de Code Police (copia aislada, datos de prueba). Cada una corre "
                 "en una transacción que se deshace; solo se cuentan filas, nunca se muestran."),
        "database": f"{state.container} (red {state.network}, sin salida)",
        "identities": {"anon": "rol anon, sin sesión",
                       "user_a": "rol authenticated, usuario de prueba A (no es dueño de ninguna fila); B es el "
                                 "'otro' usuario"},
        "writes_tested": can_write,
        "tables": report,
        "anon_definer_functions": [safe_line(f"{f['schema']}.{f['name']}()", 120) for f in found["function"]],
        "public_buckets": [safe_line(str(b["id"]), 80) for b in found["bucket"] if b.get("public")],
        "not_tested": [safe_line(f"{t['schema']}.{t['name']}", 120) for t in selected[MAX_TABLES:]],
    }
    if not can_write:
        data["writes_note"] = ("La base tiene la extensión http: sus llamadas salen aunque la transacción se deshaga, "
                               "así que solo se probó leer.")
    folder = ensure_private_dir(out_dir(project) / EVIDENCE_DIR)
    name = f"supabase-rls-{time.strftime('%Y%m%d-%H%M%S')}.json"
    atomic_write(folder / name, json.dumps(data, ensure_ascii=False, indent=1) + "\n")
    data["evidence"] = f"code-police-out/{EVIDENCE_DIR}/{name}"
    return data


def _static_targets(project: Path) -> dict[str, list[str]]:
    """Phase 1's findings by table: what each test can confirm."""
    targets: dict[str, list[str]] = {}
    for issue in supabase.review(project)["issues"]:
        if issue["id"] in ("SB1", "SB2", "SB5") and issue.get("target"):
            targets.setdefault(issue["target"], []).append(f"{issue['id']} {issue['file']}:{issue['line']}")
    return targets


def _select(found: list[dict], names: list[str] | None, static: dict[str, list[str]] | None) -> list[dict]:
    chosen = []
    for table in found:
        full = f"{table['schema']}.{table['name']}"
        if names and full not in names and table["name"] not in names:
            continue
        if static is not None and full not in static:
            continue
        chosen.append(table)
    return chosen


def _report(plan: list, results: dict, static: dict[str, list[str]]) -> list[dict]:
    tables: dict[str, dict] = {}
    for check, table, owner, runs in plan:
        entry = tables.setdefault(check.table, {
            "table": safe_line(check.table, 120), "kind": {"r": "tabla", "p": "tabla", "v": "vista",
                                                           "m": "vista materializada"}.get(table["kind"], "otra"),
            "rls": bool(table.get("rls")), "owner_column": safe_line(owner, 60) if owner else None,
            "rows": None, "planted_row_of_b": False, "static": static.get(check.table, []), "checks": []})
        raw = results.get(check.number)
        if raw is None:
            result = {"status": "missing" if runs else "skipped"}
        else:
            total, planted, result_text = raw
            result = outcome(check.op, result_text)
            if total.isdigit():
                entry["rows"] = int(total)
            entry["planted_row_of_b"] = entry["planted_row_of_b"] or planted == "1"
        entry["checks"].append({"identity": check.identity, "op": check.op, **result,
                                "owner_tested": bool(owner) and check.identity == "user_a" and check.op == "insert"})
    for entry in tables.values():
        entry["exposed"] = exposures(entry["checks"])
        if entry["rows"] == 0 and not entry["planted_row_of_b"]:
            entry["inconclusive"] = "sin filas para probar: añade datos de prueba al seed"
    return list(tables.values())


def text_lines(data: dict) -> list[str]:
    lines = ["Supabase local · pruebas de RLS (cada prueba en una transacción que se deshace; solo se cuentan filas)",
             f"Base: {data['database']} (contenedor de Code Police) · identidades: anon y usuario de prueba A "
             "(B es el otro usuario)"]
    if data.get("writes_note"):
        lines.append(f"· {data['writes_note']}")
    for entry in data["tables"]:
        head = (f"{entry['table']} · {entry['kind']} · RLS {'sí' if entry['rls'] else 'no'} · "
                f"{entry['rows'] if entry['rows'] is not None else '?'} filas")
        if entry["owner_column"]:
            head += f" · dueño: {entry['owner_column']}"
        if entry["static"]:
            head += f" · {', '.join(entry['static'][:2])}"
        lines.append(head)
        for identity, label in (("anon", "anon"), ("user_a", "usuario A")):
            shown = [f"{_LABELS[c['op']]} {_shown(c['op'], c)}" for c in entry["checks"] if c["identity"] == identity]
            lines.append(f"  {label}: " + " · ".join(shown))
        if entry["exposed"]:
            lines.append("  EXPUESTO: " + "; ".join(entry["exposed"]))
        elif entry.get("inconclusive"):
            lines.append(f"  inconcluso: {entry['inconclusive']}")
    if data["anon_definer_functions"]:
        lines.append("SECURITY DEFINER que anon puede ejecutar por RPC (no se ejecutaron): "
                     + ", ".join(data["anon_definer_functions"]))
    if data["public_buckets"]:
        lines.append("Buckets públicos: " + ", ".join(data["public_buckets"]))
    if data["not_tested"]:
        lines.append(f"Sin probar (más de {MAX_TABLES} tablas; usa --table): {len(data['not_tested'])}")
    lines.append(f"Evidencia: {data['evidence']}")
    return lines
