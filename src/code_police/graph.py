"""Graphify's map of the code, when graphify is installed: built offline, from code only.

Graphify parses code locally (tree-sitter) and answers "who calls this", "how does
this reach that" and "what does a change affect" in one command, which saves the
agent rounds of searching and reading. Code Police only ever runs its code-only
extraction: never community labeling or document extraction, which can call an AI
model, and never with the user's API keys in the environment.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from code_police.paths import WINDOWS_SYSTEM_ENV, create_exclusive, find_tool, git_env, is_link, real_subdir
from code_police.redact import safe_line

GRAPH_DIR = "graphify-out"
GRAPH_FILE = "graph.json"
BUILD_TIMEOUT = 600
# Only what graphify needs to run: no API keys, so no AI backend can be picked up.
# graphify's own folders (HOME, and on Windows USERPROFILE and the AppData ones) and what any program needs.
_KEPT_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", *WINDOWS_SYSTEM_ENV, "USERPROFILE", "APPDATA",
             "LOCALAPPDATA", "TEMP", "TMP")


def _env() -> dict[str, str]:
    env = {k: os.environ[k] for k in _KEPT_ENV if k in os.environ}
    env["GRAPHIFY_QUERY_LOG_DISABLE"] = "1"  # graphify logs every query to ~/.cache otherwise
    env.update(git_env())  # if graphify calls git, the reviewed repo's .git/config cannot run programs
    return env


def ensure_graph(project: Path) -> str:
    """Build or refresh graphify-out/graph.json. Returns missing, built, updated, existing or failed.

    A map that already exists (built by the user with graphify's own /graphify, or by an earlier review) is
    reused: only its code part is refreshed (`graphify update`, no AI model). If that refresh fails, the existing
    map is still used ("existing"), with a warning that it may be out of date.
    """
    tool = find_tool("graphify", project)
    if tool is None:
        return "missing"
    folder = project / GRAPH_DIR
    if is_link(folder) or (folder.exists() and real_subdir(project, GRAPH_DIR) is None):
        return "failed"  # a symlinked graphify-out would make graphify write outside the project
    exists = (project / GRAPH_DIR / GRAPH_FILE).is_file()
    command = [tool, "update", str(project)] if exists else [tool, "extract", str(project), "--code-only"]
    try:
        proc = subprocess.run(command, cwd=project, env=_env(), capture_output=True, text=True,
                              timeout=BUILD_TIMEOUT, stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.SubprocessError):
        return "existing" if exists else "failed"
    if proc.returncode != 0 or not (project / GRAPH_DIR / GRAPH_FILE).is_file():
        return "existing" if exists and (project / GRAPH_DIR / GRAPH_FILE).is_file() else "failed"
    _keep_out_of_git(project / GRAPH_DIR)
    return "updated" if exists else "built"


def _keep_out_of_git(folder: Path) -> None:
    """Same as code-police-out/: a ``.gitignore`` with ``*`` inside, so the map is never committed by accident."""
    if real_subdir(folder.parent, folder.name) is None:
        return
    try:  # O_EXCL | O_NOFOLLOW: never through a planted symlink, never over an existing file
        create_exclusive(folder / ".gitignore", "# Creado por Code Police: el mapa de graphify no se sube a git.\n*\n")
    except OSError:
        pass


# Only lookups that read graph.json: nothing that can call an AI model or the network.
QUERY_COMMANDS = ("def", "outline", "callers", "callees", "chain", "importers", "tests", "affected", "path", "explain")
QUERY_TIMEOUT = 60
MAX_OUTPUT_LINES = 80


def query(project: Path, command: str, args: list[str]) -> tuple[int, list[str]]:
    """Run one graphify lookup with the query log off, and return its output with secrets masked."""
    if command not in QUERY_COMMANDS:
        raise ValueError(f"Comando de graphify no permitido: {command}. Opciones: {', '.join(QUERY_COMMANDS)}.")
    tool = find_tool("graphify", project)
    if tool is None:
        raise ValueError("graphify no está instalado.")
    if not (project / GRAPH_DIR / GRAPH_FILE).is_file():
        raise ValueError("No hay mapa todavía: ejecuta `code-police brief` (lo construye).")
    proc = subprocess.run([tool, command, *args], cwd=project, env=_env(), capture_output=True, text=True,
                          timeout=QUERY_TIMEOUT, stdin=subprocess.DEVNULL, check=False)
    lines = (proc.stdout + proc.stderr).splitlines()
    if command == "outline" and args:
        lines = _only_file(project, args[0], lines)
    if command == "def":
        lines += _body_hint(lines)
    shown = [safe_line(line, 240) for line in lines[:MAX_OUTPUT_LINES]]
    if len(lines) > MAX_OUTPUT_LINES:
        shown.append(f"… {len(lines) - MAX_OUTPUT_LINES} líneas más.")
    return proc.returncode, shown


def _path_of(line: str) -> str | None:
    head = line.split(":", 1)[0]
    return head if ":" in line and head.strip() and " " not in head else None


def _only_file(project: Path, requested: str, lines: list[str]) -> list[str]:
    """graphify matches ``outline`` by file name: keep only the file that was asked for."""
    try:
        wanted = (project / requested).resolve().relative_to(project.resolve()).as_posix()
    except ValueError:
        return lines
    kept = [line for line in lines if _path_of(line) in (wanted, None)]
    if any(_path_of(line) == wanted for line in kept):
        return kept
    return lines + ["(varios archivos con ese nombre: usa la ruta completa desde la raíz del proyecto)"]


def _body_hint(lines: list[str]) -> list[str]:
    """``def`` gives the signature only: say how to read the body without another search."""
    for line in lines:
        where = line.split()[0] if line.split() else ""
        path, _, number = where.rpartition(":")
        if path and number.isdigit():
            return [f"Para leer el cuerpo: code-police show {path}:{number}-{int(number) + 40}"]
    return []
