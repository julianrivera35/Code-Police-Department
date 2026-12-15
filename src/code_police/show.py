"""Show part of a project file, or of a past version in git, with secret-looking values masked.

The agent needs to read README files, seed data and old commits to review a
project, and those are exactly where demo passwords and tokens live. Reading
them through this module keeps those values out of the conversation.
"""

from __future__ import annotations

import re
from pathlib import Path

from code_police.paths import UnsafePathError, iter_files, read_regular, run_git
from code_police.redact import one_line, safe_line

MAX_BYTES = 500_000
MAX_LINES = 400
LINE_WIDTH = 240     # grep: one compact line per match
SHOW_WIDTH = 1200    # show: long lines (test messages, minified code) are cut much later
_REV = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./~^-]{0,99}$")
_RANGE = re.compile(r"^(?P<path>.+?)(?::(?P<start>\d+)(?:-(?P<end>\d+))?)?$")


class ShowError(Exception):
    pass


def parse_target(target: str) -> tuple[str, int, int | None]:
    match = _RANGE.match(target)
    if not match:
        raise ShowError(f"No entiendo «{target}»: usa ARCHIVO o ARCHIVO:INICIO-FIN.")
    start = int(match.group("start") or 1)
    end = int(match.group("end")) if match.group("end") else None
    if end is not None and end < start:
        raise ShowError("El final del rango va antes del inicio.")
    return match.group("path"), max(start, 1), end


def _relative_inside(project: Path, name: str) -> str:
    path = (project / name).resolve()
    if not path.is_relative_to(project):
        raise UnsafePathError(f"{name} está fuera del proyecto.")
    return path.relative_to(project).as_posix()


def _read_working_copy(project: Path, rel: str) -> bytes:
    data = read_regular(project / rel, MAX_BYTES)
    if data is None:
        raise ShowError(f"{rel} no existe o no es un archivo normal.")
    return data


def _read_revision(project: Path, rel: str, rev: str) -> bytes:
    if not _REV.match(rev):
        raise ShowError("Revisión no válida: usa un hash, una rama o una etiqueta (p. ej. HEAD~3).")
    # cat-file reads the stored blob as is: no textconv, no filters, no pager; git_command adds safe settings.
    result = run_git(project, "cat-file", "blob", f"{rev}:{rel}", timeout=30)
    if result is None:
        raise ShowError("No encuentro git.")
    if result.returncode != 0:
        raise ShowError(f"git no tiene {rel} en {rev}.")
    return result.stdout[:MAX_BYTES]


def _term(text: str) -> str:
    """A search term: a regular expression when it is one, else the literal text (e.g. ``Quiz(``)."""
    text = text[:200]
    try:
        re.compile(text)
        return text
    except re.error:
        return re.escape(text)


def compile_terms(terms: list[str]) -> re.Pattern:
    return re.compile("|".join(f"(?:{_term(t)})" for t in terms), re.IGNORECASE)


MAX_GREP_MATCHES = 60
_TEXT_NAMES = {"Dockerfile", "Procfile", "Makefile", "Gemfile", ".flaskenv", ".npmrc", ".dockerignore", ".gitignore"}
MAX_LINE_SCAN = 4000
_TEXT_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".jinja", ".jinja2", ".j2",
                  ".vue", ".php", ".rb", ".go", ".java", ".cs", ".toml", ".cfg", ".ini", ".yml", ".yaml", ".json",
                  ".txt", ".md", ".rst", ".conf", ".sql", ".sh", ".env", ".example", ".sample"}


def grep(project: Path, terms: list[str], paths: list[str] | None = None, limit: int = MAX_GREP_MATCHES) -> str:
    """Search the project's text files like ``grep -rn``, with secret-looking values masked in every match.

    Use it instead of a plain grep: a search over the code also goes through seed data, README files and
    fixtures, which often hold demo passwords and tokens.
    """
    project = project.resolve()
    pattern = compile_terms(terms)
    roots = [project / _relative_inside(project, p) for p in (paths or ["."])]
    matches: list[str] = []
    total = 0
    for root in roots:
        files = [root] if root.is_file() else [
            f for f in iter_files(root)
            if f.suffix.lower() in _TEXT_SUFFIXES or f.name in _TEXT_NAMES or f.name.startswith(".env")]
        for path in files:
            data = read_regular(path, MAX_BYTES)
            if not data or b"\0" in data[:4096]:
                continue
            rel = path.relative_to(project).as_posix()
            for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                if pattern.search(line[:MAX_LINE_SCAN]):
                    total += 1
                    if len(matches) < limit:
                        matches.append(f"{one_line(rel)}:{number}: {safe_line(line, LINE_WIDTH).strip()}")
    if total > len(matches):
        matches.append(f"… {total - len(matches)} coincidencias más: acota la búsqueda (ruta o término).")
    return "\n".join(matches) if matches else "(sin coincidencias)"


def show(project: Path, target: str, rev: str | None = None, find: list[str] | str | None = None) -> str:
    """Numbered, masked lines of ``target``; with ``find``, only lines matching any of the terms."""
    project = project.resolve()
    name, start, end = parse_target(target)
    rel = _relative_inside(project, name)
    data = _read_revision(project, rel, rev) if rev else _read_working_copy(project, rel)
    if b"\0" in data[:4096]:
        raise ShowError(f"{rel} es un archivo binario.")
    lines = data.decode("utf-8", "replace").splitlines()
    cut = len(data) >= MAX_BYTES  # read_regular stops at MAX_BYTES
    terms = [find] if isinstance(find, str) else [t for t in (find or []) if t]
    pattern = compile_terms(terms) if terms else None
    last = min(end if end is not None else len(lines), len(lines))
    numbered = [(n, lines[n - 1]) for n in range(start, last + 1)
                if pattern is None or pattern.search(lines[n - 1][:MAX_LINE_SCAN])]
    shown = numbered[:MAX_LINES]
    header = f"== {one_line(rel)}" + (f" @ {rev}" if rev else "") + f" ({len(lines)} líneas; valores secretos ocultos)"
    body = [f"{n}: {safe_line(line, SHOW_WIDTH)}" for n, line in shown]
    if len(numbered) > len(shown):
        body.append(f"… {len(numbered) - len(shown)} líneas más: pide un rango más corto.")
    if start > len(lines):
        body.append(f"(el archivo tiene {len(lines)} líneas{' leídas' if cut else ''})")
    if cut:
        body.append(f"(archivo cortado: solo se leen los primeros {MAX_BYTES // 1000} KB)")
    if pattern is not None and not numbered:
        body.append("(ninguna línea coincide con " + " o ".join(repr(t) for t in terms) + ")")
    return "\n".join([header, *body])
