"""Level 2: start, verify and stop the user's app, running from the sandbox copy.

Safety properties:

- **Clean environment.** The app gets an allow-list of variables (``PATH``,
  locale, time zone, a private ``HOME``/``TMPDIR``) plus what the agent passes
  with ``--env``; the user's tokens and cloud credentials in the shell are not
  inherited unless named with ``--inherit-env``.
- **Own address only.** Code Police asks the OS which TCP sockets *its own
  process tree* listens on, records the exact ``(host, port)``, and before every
  request checks that pair is still owned by that tree and still loopback-only.
- **No stray kills.** The state file records the process id and its start time;
  ``stop`` signals nothing unless both still match, so a reused PID or a planted
  state file cannot redirect a kill. Stopping reaches everything the app started
  (its process group on macOS and Linux, its process tree on Windows: ``procs``).
- **No orphans.** State is saved right after the process starts, and an
  interrupted or failed start stops it.
- **Several apps, one copy.** A monorepo's frontend and backend, or a few
  services, run at once with a name each (``--app``), from a folder of the same
  copy (``--dir``). Each may reach the ports of the apps Code Police already
  started (``{PORT:name}`` in its command or ``--env``), and nothing else.
"""

from __future__ import annotations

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

from code_police import localdb, netblock, netguard, procs
from code_police.guard import LocalOnlyError, check_address, free_local_port
from code_police.paths import (
    OUT_DIR,
    VENV_DIRS,
    WINDOWS_SYSTEM_ENV,
    atomic_write,
    ensure_private_dir,
    is_virtualenv,
    out_dir,
    read_regular,
    real_subdir,
    run_dir,
)
from code_police.redact import hide_secret_line, safe_line
from code_police.sandbox import SANDBOX, make_sandbox

STATE_FILE = "service.json"
LOG_FILE = "service.log"
APPS_DIR = "apps"  # one folder per app: its state and its log
DEFAULT_APP = "app"
_APP_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
# {PORT:name}: another app of the run; {DATABASE_URL}, {DB_PORT}…: the test database (`code-police database`).
_PLACEHOLDER = re.compile(r"\{(PORT:[^}]*|DATABASE_URL|DB_HOST|DB_PORT|DB_USER|DB_PASSWORD|DB_NAME)\}")
SESSIONS_DIR = "sessions"
RUN_ID_VAR = "CODE_POLICE_RUN_ID"
START_POLL_SECONDS = 0.3
STOP_GRACE_SECONDS = 3.0

# Variables the app inherits from the agent's shell; everything else must be passed explicitly.
_INHERITED = ("PATH", "LANG", "LANGUAGE", "TZ", "TERM", "SHELL", "USER", "LOGNAME", *WINDOWS_SYSTEM_ENV)


class ServiceError(RuntimeError):
    pass


@dataclass
class ServiceState:
    pid: int
    started: str  # process start time as reported by `ps`, to recognise the process later
    run_id: str
    command: list[str]
    sandbox: str
    log: str
    host: str = ""
    port: int = 0
    listeners: list[str] = field(default_factory=list)
    exposure_allowed: bool = False
    network: str = ""
    allowed_ports: list[int] = field(default_factory=list)  # local services the user approved (--allow-port)
    name: str = DEFAULT_APP
    cwd: str = ""  # folder of the copy it runs from (a monorepo's apps/web)
    reaches: dict[str, int] = field(default_factory=dict)  # other apps of the run whose ports it may reach
    database_port: int = 0  # the test database it may reach, if one was running when it started

    def save(self, base: Path) -> None:
        atomic_write(base / STATE_FILE, json.dumps(asdict(self), indent=2) + "\n")

    @classmethod
    def load(cls, base: Path) -> "ServiceState":
        raw = read_regular(base / STATE_FILE, 100_000)
        if not raw:
            raise ServiceError("No hay ninguna app corriendo. Iníciala con `code-police serve -- COMANDO`.")
        try:
            data = json.loads(raw)
            known = {f.name for f in fields(cls)}
            return cls(**{k: v for k, v in data.items() if k in known})
        except (ValueError, TypeError) as exc:
            raise ServiceError(f"El estado de la app está dañado ({exc}); ejecuta `code-police stop`.") from None


def _is_loopback(host: str) -> bool:
    try:
        check_address(host)
        return True
    except LocalOnlyError:
        return False


def _exposed(found: list[tuple[str, int]]) -> list[str]:
    return [f"{h}:{p}" for h, p in found if not _is_loopback(h)]


def _log_tail(path: Path, lines: int = 15) -> str:
    """The end of the app's log, as shown in error messages: masked (startup errors often print the config)."""
    text = (read_regular(path, 200_000, tail=True) or b"").decode("utf-8", "replace")
    return "\n".join(hide_secret_line(safe_line(line, 300)) for line in text.splitlines()[-lines:])


def _is_ours(state: ServiceState) -> bool:
    """The PID still belongs to the process Code Police started (not a reused PID)."""
    if not state.pid or not state.started or not procs.leads_group(state.pid):
        return False
    return procs.start_time(state.pid) == state.started


def _check_name(name: str) -> str:
    if not _APP_NAME.fullmatch(name):
        raise ServiceError(f"«{name[:40]}» no sirve como nombre de app: usa minúsculas, números, - y _ (máximo 32).")
    return name


def _states(base: Path) -> list[tuple[Path, ServiceState]]:
    """The saved state of every app of the run, with the folder it lives in (and the single app of older runs)."""
    apps = real_subdir(base, APPS_DIR)
    folders = [base] + (sorted(p for p in apps.iterdir() if real_subdir(apps, p.name)) if apps else [])
    found = []
    for folder in folders:
        if (folder / STATE_FILE).is_file():
            try:
                found.append((folder, ServiceState.load(folder)))
            except ServiceError:
                found.append((folder, ServiceState(0, "", "", [], "", "", name=folder.name)))  # damaged: cleared
    return found


def running_apps(project: Path) -> dict[str, ServiceState]:
    return {state.name: state for _, state in _states(run_dir(project)) if _is_ours(state)}


def stop(project: Path, name: str | None = None) -> list[ServiceState]:
    """Stop one app, or all of them: the apps that were there (running or not), so their logs can be read."""
    stopped = []
    for folder, state in _states(run_dir(project)):
        if name is not None and state.name != name:
            continue
        if _is_ours(state):
            procs.stop_tree(state.pid, STOP_GRACE_SECONDS)
        (folder / STATE_FILE).unlink(missing_ok=True)
        stopped.append(state)
    return stopped


def is_running(project: Path, name: str | None = None) -> bool:
    apps = running_apps(project)
    return bool(apps) if name is None else name in apps


def _child_env(base: Path, extra: dict[str, str], inherit: list[str], port: str, run_id: str,
               allow_network: bool = False, ports: list[int] | None = None) -> dict[str, str]:
    home = ensure_private_dir(base / "home")
    tmp = ensure_private_dir(base / "tmp")
    env = {k: os.environ[k] for k in _INHERITED if k in os.environ}
    env.update({k: v for k, v in os.environ.items() if k.startswith("LC_")})
    env.update({k: os.environ[k] for k in inherit if k in os.environ})
    env.update({
        "HOME": str(home), "TMPDIR": str(tmp), **_windows_private_dirs(home, tmp),
        "HOST": "127.0.0.1", "BIND": "127.0.0.1", "PORT": port,
        "FLASK_RUN_HOST": "127.0.0.1", "FLASK_RUN_PORT": port, "PYTHONUNBUFFERED": "1",
        "PYTHONIOENCODING": "utf-8",  # output Code Police reads as UTF-8 (Windows would use its ANSI code page)
        RUN_ID_VAR: run_id,
        **_DEBUG_OFF,  # set before the app starts, so a .flaskenv in the copy cannot turn the debugger on
    })
    env.update(extra)
    if not allow_network:  # after --env, so no --env value can loosen the guard
        env.update(netguard.environment(base, run_id, ports or [int(port)], extra.get("PYTHONPATH", "")))
    return env


def _windows_private_dirs(home: Path, tmp: Path) -> dict[str, str]:
    """On Windows, programs find the user's folders through these variables, not HOME: all point to the run folder."""
    if sys.platform != "win32":
        return {}
    return {"USERPROFILE": str(home), "TEMP": str(tmp), "TMP": str(tmp),
            "APPDATA": str(ensure_private_dir(home / "AppData" / "Roaming")),
            "LOCALAPPDATA": str(ensure_private_dir(home / "AppData" / "Local"))}


# Interactive debuggers (Werkzeug's, behind FLASK_DEBUG or `flask run --debug`) run any code typed into an
# error page. The copy may carry a .flaskenv that turns one on: it is forced off and never accepted.
_DEBUG_OFF = {"FLASK_DEBUG": "0"}
_DEBUG_FLAGS = {"--debug", "--debugger", "--inspect", "--inspect-brk"}
_FALSE_VALUES = {"", "0", "false", "no", "off"}
_DEBUGGER_ACTIVE = "Debugger is active"


# Inside the real project only these may be referenced (the interpreter and dependencies, never the code or data).
_TOOL_DIRS = VENV_DIRS | {"node_modules"}  # and any other virtualenv (a folder with a pyvenv.cfg)


def _comparable(text: str) -> str:
    """A path as the file system compares it: case-insensitive on macOS and Windows, either slash on Windows."""
    if sys.platform == "win32":
        return os.path.normcase(text)
    return text.casefold() if sys.platform == "darwin" else text


def _real_project_path(text: str, project: Path) -> str | None:
    """The first absolute path in ``text`` that points into the real project outside its tool folders."""
    haystack = _comparable(text)
    for root in {str(project), str(project.resolve())}:
        needle = _comparable(root)
        start = haystack.find(needle)
        while start != -1:
            rest = haystack[start + len(needle):]
            if rest[:1] in ("", "/", "\\"):
                first = rest.lstrip("/\\").split("/", 1)[0].split("\\", 1)[0]
                if first not in _TOOL_DIRS and not (first and is_virtualenv(Path(root) / first)):
                    return haystack[start:].split()[0]
            start = haystack.find(needle, start + 1)
    return None


def check_command(command: list[str], extra: dict[str, str], project: Path | None = None) -> None:
    """Refuse malformed commands, interactive debuggers, and anything pointing at the real project's code or data."""
    if not command:
        raise ServiceError("Falta el comando (después de `--`).")
    if command[0].startswith("-"):
        raise ServiceError(
            f"El comando empieza por «{command[0][:40]}»: las opciones de code-police (--env, --inherit-env…) van "
            "antes de `--`, cada una por separado. En zsh, una variable con varias opciones no se divide sola.")
    if project is not None:
        for item in [*command, *extra.values()]:
            real = _real_project_path(item, project)
            if real:
                raise ServiceError(
                    f"«{real[:120]}» apunta al proyecto real. Code Police solo ejecuta la copia aislada: usa rutas "
                    "relativas (se resuelven dentro de la copia) o {SANDBOX}/… Solo se aceptan rutas del proyecto "
                    "dentro de .venv, venv, env o node_modules (el intérprete y las dependencias).")
    words = {word for item in command for word in item.split()}  # also inside `sh -c "flask run --debug"`
    flags = {w for w in words if w in _DEBUG_FLAGS or w.startswith(("--inspect", "--debugger"))} - {"--no-debugger"}
    if flags:
        raise ServiceError(f"{', '.join(sorted(flags))} activa el depurador interactivo, que permite ejecutar "
                           "código desde el navegador. Quítalo (con Flask, usa `--no-debugger`).")
    for name in _DEBUG_OFF:
        if extra.get(name, "").strip().lower() not in _FALSE_VALUES:
            raise ServiceError(f"{name} activaría el depurador interactivo, que permite ejecutar código desde el "
                               "navegador: Code Police no lo activa en la copia.")


def parent_env_files(sandbox: Path) -> list[Path]:
    """`.env` files above the sandbox copy: tools like `flask run` or `load_dotenv()` walk up and load them."""
    return [parent / name for parent in sandbox.parents for name in (".env", ".flaskenv")
            if (parent / name).is_file()]


def _refuse_parent_env(sandbox: Path) -> None:
    found = parent_env_files(sandbox)
    if found:
        raise ServiceError(
            "Hay archivos de entorno por encima de la copia aislada (" + ", ".join(map(str, found)) + "): la app "
            "podría cargarlos al buscar `.env` en carpetas superiores. Muévelos, o define CODE_POLICE_HOME con una "
            "carpeta sin archivos .env por encima."
        )


def expand(value: str, *, port: str, sandbox: Path, apps: dict[str, int] | None = None,
           database: dict[str, str] | None = None) -> str:
    """Placeholders in commands and ``--env`` values: ``{PORT}``, ``{SANDBOX}``, ``{PORT:name}`` (the port of
    another app of the run) and the test database's ``{DATABASE_URL}``, ``{DB_PORT}``…"""
    def replace(match: re.Match) -> str:
        key = match.group(1)
        if key.startswith("PORT:"):
            name = key[5:]
            if name not in (apps or {}):
                raise ServiceError(f"{{PORT:{name[:40]}}}: no hay ninguna app «{name[:40]}» corriendo. Arráncala "
                                   f"antes con `code-police serve --app {name[:40]} -- …`.")
            return str((apps or {})[name])
        if not database:
            raise ServiceError(f"{{{key}}}: no hay base de prueba. Arráncala con `code-police database start "
                               "postgres` (o mysql).")
        return database[key]

    return _PLACEHOLDER.sub(replace, value).replace("{PORT}", port).replace("{SANDBOX}", str(sandbox))


def _workdir(sandbox: Path, folder: str | None) -> Path:
    """The folder of the copy a command runs from: a real folder inside it, never a link or a path outside."""
    if not folder:
        return sandbox
    parts = Path(folder.replace("\\", "/")).parts
    target = None if Path(folder).is_absolute() or ".." in parts else real_subdir(sandbox, *parts)
    if target is None:
        raise ServiceError(f"--dir {folder[:80]}: tiene que ser una carpeta de la copia aislada, con una ruta "
                           "relativa al proyecto (por ejemplo apps/web), sin `..` ni enlaces.")
    return target


@dataclass
class _Launch:
    argv: list[str]
    env: dict[str, str]
    port: str
    run_id: str
    system_block: bool
    ports: list[int]


def _launch(base: Path, profile_dir: Path, sandbox: Path, command: list[str], env: dict[str, str] | None,
            inherit_env: list[str] | None, allow_network: bool, allow_ports: list[int] | None,
            apps: dict[str, int], database: localdb.DbState | None) -> _Launch:
    """How to run a command in the copy: clean environment, placeholders filled in, network block in front.

    The block lets it reach, on this machine, only its own port, the ports of the other apps and of the test
    database Code Police started for this run, the ports the user approved, and Unix sockets inside the run folder.
    """
    port = str(free_local_port())
    run_id = secrets.token_hex(8)
    ports = sorted({int(port), *apps.values(), *([database.port] if database else []), *(allow_ports or [])})
    names = {"apps": apps, "database": database.placeholders() if database else None}
    extra = {k: expand(v, port=port, sandbox=sandbox, **names) for k, v in (env or {}).items()}
    child_env = _child_env(base, extra, inherit_env or [], port, run_id, allow_network, ports)
    block = [] if allow_network else netblock.prefix(profile_dir, ports=ports, unix_dir=base)
    argv = block + [expand(arg, port=port, sandbox=sandbox, **names) for arg in command]
    return _Launch(argv, child_env, port, run_id, bool(block), ports)


def start(
    project: Path,
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    inherit_env: list[str] | None = None,
    timeout: float = 30.0,
    allow_all_interfaces: bool = False,
    reuse_sandbox: bool = False,
    allow_network: bool = False,
    allow_ports: list[int] | None = None,
    name: str = DEFAULT_APP,
    cwd: str | None = None,
) -> ServiceState:
    check_command(command, env or {}, project)
    project = project.resolve()
    base = run_dir(project)
    folder = ensure_private_dir(base / APPS_DIR / _check_name(name))
    stop(project, name)
    others = running_apps(project)
    sandbox = base / SANDBOX
    if others:  # the other apps run from this copy: it is kept as it is
        if not sandbox.is_dir():
            raise ServiceError("Las otras apps de la prueba ya no tienen su copia aislada: `code-police stop` y "
                               "arráncalas de nuevo.")
    else:
        # Identities (cookie jars) from a previous run would mislead the new one.
        sessions = real_subdir(project, OUT_DIR, SESSIONS_DIR)  # never through a symlink
        if sessions is not None:
            shutil.rmtree(sessions, ignore_errors=True)
        if not (reuse_sandbox and sandbox.is_dir()):
            sandbox = make_sandbox(project)
    workdir = _workdir(sandbox, cwd)
    _refuse_parent_env(sandbox)
    reaches = {other: state.port for other, state in others.items() if state.port}
    database = localdb.running(project)
    launch = _launch(base, folder, sandbox, command, env, inherit_env, allow_network, allow_ports, reaches, database)
    log_path = folder / LOG_FILE

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    log_fd = os.open(log_path, flags, 0o600)
    try:
        proc = subprocess.Popen(launch.argv, cwd=workdir, env=launch.env, stdout=log_fd, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, **procs.POPEN_OPTIONS)
    except OSError as exc:
        raise ServiceError(f"No se pudo arrancar la app: {exc}") from None
    finally:
        os.close(log_fd)

    state = ServiceState(proc.pid, procs.start_time(proc.pid), launch.run_id, launch.argv, str(sandbox), str(log_path),
                         name=name, cwd=workdir.relative_to(sandbox).as_posix() if workdir != sandbox else "",
                         reaches=reaches, database_port=database.port if database else 0)
    state.save(folder)
    try:
        found = _wait_for_listeners(proc, timeout, log_path)
        if _DEBUGGER_ACTIVE in (read_regular(log_path, 200_000) or b"").decode("utf-8", "replace"):
            raise ServiceError("La app arrancó con el depurador interactivo activo (por ejemplo `app.run(debug=True)` "
                               "en el código): se detuvo. Arráncala con un comando que no lo active.")
        exposed = _exposed(found)
        if exposed and not allow_all_interfaces:
            raise ServiceError(
                "La app escucha en todas las interfaces (" + ", ".join(exposed) + "): mientras dure la prueba, "
                "otros equipos de tu red podrían alcanzarla. Haz que escuche en 127.0.0.1 (muchas apps leen la "
                "variable HOST) o, si el usuario lo acepta, usa --allow-all-interfaces."
            )
        loopback = [pair for pair in found if _is_loopback(pair[0])]
        preferred = [pair for pair in loopback if str(pair[1]) == launch.port] or loopback
        if not preferred:
            raise ServiceError("La app no escucha en ninguna dirección local (127.0.0.1 o ::1).")
        state.host, state.port = check_address(preferred[0][0]), preferred[0][1]
        state.listeners = [f"{h}:{p}" for h, p in found]
        state.exposure_allowed = allow_all_interfaces
        state.network = netguard.status(base, launch.run_id, allow_network, launch.system_block)
        state.allowed_ports = sorted(set(allow_ports or []))
        state.save(folder)
    except BaseException:
        stop(project, name)
        raise
    return state


def _wait_for_listeners(proc: subprocess.Popen, timeout: float, log_path: Path) -> list[tuple[str, int]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ServiceError(f"La app terminó al arrancar (código {proc.returncode}).\n{_log_tail(log_path)}")
        found = procs.listeners(proc.pid)
        if found:
            return found
        time.sleep(START_POLL_SECONDS)
    raise ServiceError(f"La app no abrió ningún puerto en {timeout:.0f} s.\n{_log_tail(log_path)}")


def verify_running(project: Path, name: str | None = None) -> ServiceState:
    """The app Code Police started (the only one, or the one named) is alive, still owns its exact address and is
    not exposed."""
    states = {state.name: state for _, state in _states(run_dir(project))}
    if not states:
        raise ServiceError("No hay ninguna app corriendo. Iníciala con `code-police serve -- COMANDO`.")
    if name is None and len(states) > 1:
        raise ServiceError(f"Hay varias apps en la prueba ({', '.join(sorted(states))}): elige una con --app NOMBRE.")
    state = states.get(name) if name is not None else next(iter(states.values()))
    if state is None:
        raise ServiceError(f"No hay ninguna app «{name}» en la prueba (hay: {', '.join(sorted(states))}).")
    if not _is_ours(state):
        raise ServiceError("La app que Code Police inició ya no está corriendo.")
    found = procs.listeners(state.pid)
    if (state.host, state.port) not in found:
        raise ServiceError(f"{state.host}:{state.port} ya no pertenece a la app que Code Police inició; "
                           "no se envía nada.")
    exposed = _exposed(found)
    if exposed and not state.exposure_allowed:
        stop(project, state.name)
        raise ServiceError("La app empezó a escuchar en todas las interfaces (" + ", ".join(exposed) +
                           "); se detiene la prueba.")
    return state


PREPARE_OUTPUT_LINES = 20
PREPARE_LOG_DIR = "registros"
LAST_PREPARE_LOG = "prepare-ultimo.txt"


def _save_output(project: Path, lines: list[str]) -> None:
    """The whole output (masked) in code-police-out/registros/, for `code-police show` (e.g. a test run)."""
    folder = ensure_private_dir(out_dir(project) / PREPARE_LOG_DIR)
    atomic_write(folder / LAST_PREPARE_LOG, "\n".join(hide_secret_line(safe_line(line, 500)) for line in lines) + "\n")


def prepare(
    project: Path,
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    inherit_env: list[str] | None = None,
    timeout: float = 600.0,
    allow_network: bool = False,
    allow_ports: list[int] | None = None,
    cwd: str | None = None,
) -> tuple[int, list[str], str]:
    """Run a setup command (migrations, seed, scripts) inside the sandbox copy.

    Same clean environment and ``{SANDBOX}`` replacement as ``start``, so setup
    never inherits the user's credentials and never points at the real project.
    Returns the exit code and the last lines of output, with lines that look
    like they contain a secret hidden (seed commands often print passwords).
    """
    check_command(command, env or {}, project)
    project = project.resolve()
    base = run_dir(project)
    sandbox = base / SANDBOX
    if not sandbox.is_dir():
        raise ServiceError("No hay copia aislada todavía: ejecuta `code-police sandbox` primero.")
    _refuse_parent_env(sandbox)
    apps = {name: state.port for name, state in running_apps(project).items() if state.port}
    launch = _launch(base, base / netguard.DIR, sandbox, command, env, inherit_env, allow_network, allow_ports, apps,
                     localdb.running(project))
    try:
        proc = subprocess.Popen(launch.argv, cwd=_workdir(sandbox, cwd), env=launch.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                **procs.POPEN_OPTIONS)  # its own process group: a timeout stops what it started
    except OSError as exc:
        raise ServiceError(f"No se pudo ejecutar el comando: {exc}") from None
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException as exc:  # timeout or Ctrl-C: nothing it started keeps running in the copy
        procs.kill_tree(proc.pid)
        try:
            proc.communicate(timeout=STOP_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        if isinstance(exc, subprocess.TimeoutExpired):
            raise ServiceError(f"El comando tardó más de {timeout:.0f} s y se detuvo, con los procesos que "
                               "había iniciado.") from None
        raise
    output = (stdout + stderr).decode("utf-8", "replace").splitlines()  # any output, even not UTF-8, is shown
    _save_output(project, output)
    blocked = [line for line in output if line.startswith(netguard.LOG_PREFIX)]
    rest = [line for line in output if line not in blocked]
    lines = blocked[:5] + rest[-(PREPARE_OUTPUT_LINES - len(blocked[:5])):]  # what was blocked always shows
    return (proc.returncode, [hide_secret_line(safe_line(line, 300)) for line in lines],
            netguard.status(base, launch.run_id, allow_network, launch.system_block))
