"""Level 2: start, verify and stop the user's app, running from the sandbox copy.

Safety properties:

- **Clean environment.** The app gets an allow-list of variables (``PATH``,
  locale, time zone, a private ``HOME``/``TMPDIR``) plus what the agent passes
  with ``--env``; the user's tokens and cloud credentials in the shell are not
  inherited unless named with ``--inherit-env``.
- **Own address only.** Code Police asks the OS which TCP sockets *its own
  process tree* listens on, records the exact ``(host, port)``, and before every
  request checks that pair is still owned by that tree and still loopback-only.
- **No stray kills.** The state file records the process start time and a random
  run id placed in the app's environment; ``stop`` signals nothing unless both
  still match, so a reused PID or a planted state file cannot redirect a kill.
- **No orphans.** State is saved right after the process starts, and an
  interrupted or failed start stops it.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import subprocess
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from code_police import netblock
from code_police.guard import LocalOnlyError, check_address, free_local_port
from code_police.paths import (
    OUT_DIR,
    VENV_DIRS,
    atomic_write,
    ensure_private_dir,
    is_virtualenv,
    out_dir,
    read_regular,
    real_subdir,
    run_dir,
    system_tool,
)
from code_police.redact import hide_secret_line, safe_line
from code_police.sandbox import SANDBOX, make_sandbox

STATE_FILE = "service.json"
LOG_FILE = "service.log"
SESSIONS_DIR = "sessions"
RUN_ID_VAR = "CODE_POLICE_RUN_ID"
START_POLL_SECONDS = 0.3
STOP_GRACE_SECONDS = 3.0

# Variables the app inherits from the agent's shell; everything else must be passed explicitly.
_INHERITED = ("PATH", "LANG", "LANGUAGE", "TZ", "TERM", "SHELL", "USER", "LOGNAME", "SYSTEMROOT")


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


def _ps(*args: str) -> str:
    ps = system_tool("ps")
    if ps is None:
        raise ServiceError("No encuentro `ps` en las carpetas del sistema.")
    return subprocess.run([ps, *args], capture_output=True, text=True, check=False).stdout


def _start_time(pid: int) -> str:
    return _ps("-o", "lstart=", "-p", str(pid)).strip()


def _descendants(root_pid: int) -> set[int]:
    children: dict[int, list[int]] = {}
    for line in _ps("-A", "-o", "pid=", "-o", "ppid=").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            children.setdefault(int(parts[1]), []).append(int(parts[0]))
    found, stack = {root_pid}, [root_pid]
    while stack:
        for child in children.get(stack.pop(), []):
            if child not in found:
                found.add(child)
                stack.append(child)
    return found


def listeners(root_pid: int) -> list[tuple[str, int]]:
    """(host, port) pairs on which the process tree of ``root_pid`` listens for TCP."""
    lsof = system_tool("lsof")
    if lsof is None:
        raise ServiceError("No se encontró `lsof`, necesario para verificar qué puerto abre la app.")
    pids = ",".join(str(p) for p in sorted(_descendants(root_pid)))
    out = subprocess.run([lsof, "-nP", "-a", "-iTCP", "-sTCP:LISTEN", "-p", pids, "-Fn"],
                         capture_output=True, text=True, check=False).stdout
    result: list[tuple[str, int]] = []
    for line in out.splitlines():
        if not line.startswith("n"):
            continue
        host, _, port = line[1:].rpartition(":")
        pair = (host.strip("[]"), int(port)) if port.isdigit() else None
        if pair and pair not in result:
            result.append(pair)
    return result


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
    if not state.pid or not state.started:
        return False
    try:
        if os.getpgid(state.pid) != state.pid:
            return False
    except ProcessLookupError:
        return False
    return _start_time(state.pid) == state.started


def stop(project: Path) -> bool:
    base = run_dir(project)
    try:
        state = ServiceState.load(base)
    except ServiceError:
        return False
    if _is_ours(state):
        try:
            os.killpg(state.pid, signal.SIGTERM)
            deadline = time.monotonic() + STOP_GRACE_SECONDS
            while time.monotonic() < deadline:
                time.sleep(0.1)
                os.killpg(state.pid, 0)
            os.killpg(state.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    (base / STATE_FILE).unlink(missing_ok=True)
    return True


def is_running(project: Path) -> bool:
    try:
        return _is_ours(ServiceState.load(run_dir(project)))
    except ServiceError:
        return False


def _child_env(base: Path, extra: dict[str, str], inherit: list[str], port: str, run_id: str,
               allow_network: bool = False) -> dict[str, str]:
    home = ensure_private_dir(base / "home")
    env = {k: os.environ[k] for k in _INHERITED if k in os.environ}
    env.update({k: v for k, v in os.environ.items() if k.startswith("LC_")})
    env.update({k: os.environ[k] for k in inherit if k in os.environ})
    env.update({
        "HOME": str(home), "TMPDIR": str(ensure_private_dir(base / "tmp")),
        "HOST": "127.0.0.1", "BIND": "127.0.0.1", "PORT": port,
        "FLASK_RUN_HOST": "127.0.0.1", "FLASK_RUN_PORT": port, "PYTHONUNBUFFERED": "1",
        RUN_ID_VAR: run_id,
        **_DEBUG_OFF,  # set before the app starts, so a .flaskenv in the copy cannot turn the debugger on
    })
    env.update(extra)
    if not allow_network:
        guard, mark = _netguard(base, run_id)
        mark.unlink(missing_ok=True)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (str(guard), extra.get("PYTHONPATH", "")) if p)
        env[NETGUARD_MARK_VAR] = str(mark)
    return env


# Interactive debuggers (Werkzeug's, behind FLASK_DEBUG or `flask run --debug`) run any code typed into an
# error page. The copy may carry a .flaskenv that turns one on: it is forced off and never accepted.
_DEBUG_OFF = {"FLASK_DEBUG": "0"}
_DEBUG_FLAGS = {"--debug", "--debugger", "--inspect", "--inspect-brk"}
_FALSE_VALUES = {"", "0", "false", "no", "off"}
_DEBUGGER_ACTIVE = "Debugger is active"


# Network guard for Python apps: a sitecustomize.py placed first on PYTHONPATH installs an audit hook
# (which cannot be removed) that refuses every connection and name lookup outside this machine. It runs in
# the app, its seed and migrations, and any Python process they start. It cannot see non-Python apps.
NETGUARD_DIR = "netguard"
NETGUARD_MARK_VAR = "CODE_POLICE_NETGUARD_MARK"
NETGUARD_LOG_PREFIX = "code-police: bloqueada"
NETGUARD_SOURCE = '''"""Installed by Code Police: no connection or name lookup may leave this machine."""
import ipaddress
import os
import sys

_LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def _local(host):
    if host is None:
        return True
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    host = str(host).strip().strip("[]").lower()
    if host in ("", "*") or host in _LOCAL_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


def _refuse(what, host):
    print(f"code-police: bloqueada {what} hacia {host!r} (fuera de este equipo)", file=sys.stderr, flush=True)
    raise PermissionError(f"Code Police bloqueó {what} hacia {host!r}: fuera de este equipo")


def _hook(event, args):
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        address = args[1] if len(args) > 1 else None
        if isinstance(address, tuple) and address and not _local(address[0]):
            _refuse("una conexión", address[0])
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex"):
        if args and not _local(args[0]):
            _refuse("una resolución de nombre", args[0])
    elif event == "socket.gethostbyaddr":
        if args and not _local(args[0]):
            _refuse("una resolución inversa", args[0])
    elif event == "socket.getnameinfo":
        sockaddr = args[0] if args else None
        if isinstance(sockaddr, tuple) and sockaddr and not _local(sockaddr[0]):
            _refuse("una resolución inversa", sockaddr[0])


sys.addaudithook(_hook)
_mark = os.environ.get("CODE_POLICE_NETGUARD_MARK")
if _mark:
    try:
        open(_mark, "a").close()
    except OSError:
        pass
'''


def _netguard(base: Path, run_id: str) -> tuple[Path, Path]:
    """The folder to put first on PYTHONPATH, and the marker file the guard creates when it loads."""
    folder = ensure_private_dir(base / NETGUARD_DIR)
    atomic_write(folder / "sitecustomize.py", NETGUARD_SOURCE, mode=0o600)
    return folder, folder / f"activo-{run_id}"


def network_status(base: Path, run_id: str, allowed: bool, system_block: bool) -> str:
    if allowed:
        return netblock.STATUS_ALLOWED
    if system_block:
        return netblock.STATUS_SYSTEM
    if (base / NETGUARD_DIR / f"activo-{run_id}").exists():
        return netblock.STATUS_PYTHON_ONLY
    return netblock.STATUS_NONE


# Inside the real project only these may be referenced (the interpreter and dependencies, never the code or data).
_TOOL_DIRS = VENV_DIRS | {"node_modules"}  # and any other virtualenv (a folder with a pyvenv.cfg)


def _real_project_path(text: str, project: Path) -> str | None:
    """The first absolute path in ``text`` that points into the real project outside its tool folders."""
    for root in {str(project), str(project.resolve())}:
        start = text.find(root)
        while start != -1:
            rest = text[start + len(root):]
            if rest[:1] in ("", "/", "\\"):
                first = rest.lstrip("/\\").split("/", 1)[0].split("\\", 1)[0]
                if first not in _TOOL_DIRS and not (first and is_virtualenv(Path(root) / first)):
                    return root + rest.split()[0] if rest else root
            start = text.find(root, start + 1)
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


def expand(value: str, *, port: str, sandbox: Path) -> str:
    """``{PORT}`` and ``{SANDBOX}`` placeholders in commands and ``--env`` values."""
    return value.replace("{PORT}", port).replace("{SANDBOX}", str(sandbox))


@dataclass
class _Launch:
    argv: list[str]
    env: dict[str, str]
    port: str
    run_id: str
    system_block: bool


def _launch(base: Path, sandbox: Path, command: list[str], env: dict[str, str] | None,
            inherit_env: list[str] | None, allow_network: bool) -> _Launch:
    """How to run a command in the copy: clean environment, placeholders filled in, network block in front."""
    port = str(free_local_port())
    run_id = secrets.token_hex(8)
    extra = {k: expand(v, port=port, sandbox=sandbox) for k, v in (env or {}).items()}
    child_env = _child_env(base, extra, inherit_env or [], port, run_id, allow_network)
    block = [] if allow_network else netblock.prefix(base / NETGUARD_DIR)
    argv = block + [expand(arg, port=port, sandbox=sandbox) for arg in command]
    return _Launch(argv, child_env, port, run_id, bool(block))


def _kill_group(pid: int) -> None:
    """Stop a command and everything it started (it runs in its own process group)."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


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
) -> ServiceState:
    check_command(command, env or {}, project)
    project = project.resolve()
    base = run_dir(project)
    stop(project)
    # Identities (cookie jars) from a previous run would mislead the new one.
    sessions = real_subdir(project, OUT_DIR, SESSIONS_DIR)  # never through a symlink
    if sessions is not None:
        shutil.rmtree(sessions, ignore_errors=True)
    sandbox = base / SANDBOX
    if not (reuse_sandbox and sandbox.is_dir()):
        sandbox = make_sandbox(project)
    _refuse_parent_env(sandbox)
    launch = _launch(base, sandbox, command, env, inherit_env, allow_network)
    log_path = base / LOG_FILE

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    log_fd = os.open(log_path, flags, 0o600)
    try:
        proc = subprocess.Popen(launch.argv, cwd=sandbox, env=launch.env, stdout=log_fd, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError as exc:
        raise ServiceError(f"No se pudo arrancar la app: {exc}") from None
    finally:
        os.close(log_fd)

    state = ServiceState(proc.pid, _start_time(proc.pid), launch.run_id, launch.argv, str(sandbox), str(log_path))
    state.save(base)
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
        state.network = network_status(base, launch.run_id, allow_network, launch.system_block)
        state.save(base)
    except BaseException:
        stop(project)
        raise
    return state


def _wait_for_listeners(proc: subprocess.Popen, timeout: float, log_path: Path) -> list[tuple[str, int]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ServiceError(f"La app terminó al arrancar (código {proc.returncode}).\n{_log_tail(log_path)}")
        found = listeners(proc.pid)
        if found:
            return found
        time.sleep(START_POLL_SECONDS)
    raise ServiceError(f"La app no abrió ningún puerto en {timeout:.0f} s.\n{_log_tail(log_path)}")


def verify_running(project: Path) -> ServiceState:
    """The app Code Police started is alive, still owns its exact address and is not exposed."""
    state = ServiceState.load(run_dir(project))
    if not _is_ours(state):
        raise ServiceError("La app que Code Police inició ya no está corriendo.")
    found = listeners(state.pid)
    if (state.host, state.port) not in found:
        raise ServiceError(f"{state.host}:{state.port} ya no pertenece a la app que Code Police inició; "
                           "no se envía nada.")
    exposed = _exposed(found)
    if exposed and not state.exposure_allowed:
        stop(project)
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
    launch = _launch(base, sandbox, command, env, inherit_env, allow_network)
    try:
        proc = subprocess.Popen(launch.argv, cwd=sandbox, env=launch.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                start_new_session=True)  # its own process group: a timeout stops what it started
    except OSError as exc:
        raise ServiceError(f"No se pudo ejecutar el comando: {exc}") from None
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException as exc:  # timeout or Ctrl-C: nothing it started keeps running in the copy
        _kill_group(proc.pid)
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
    blocked = [line for line in output if line.startswith(NETGUARD_LOG_PREFIX)]
    rest = [line for line in output if line not in blocked]
    lines = blocked[:5] + rest[-(PREPARE_OUTPUT_LINES - len(blocked[:5])):]  # what was blocked always shows
    return (proc.returncode, [hide_secret_line(safe_line(line, 300)) for line in lines],
            network_status(base, launch.run_id, allow_network, launch.system_block))
