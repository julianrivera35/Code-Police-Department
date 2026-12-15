"""Snapshot, compare and restore the SQLite test databases used during local tests.

Only SQLite files inside the sandbox copy are accepted, so the user's own
database file is never modified. Snapshots live in the private run directory,
outside the project. Other engines (PostgreSQL, MySQL) belong to level 3
(Docker), where the whole database would run in a container.
"""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from code_police.paths import ensure_private_dir, iter_files, read_regular, run_dir
from code_police.redact import HIDDEN, HIDDEN_CHANGED, clean_text, is_secret_name, safe_line
from code_police.sandbox import sandbox_path

MAX_ROWS_SHOWN = 10
LOCK_TIMEOUT_SECONDS = 2
SQLITE_MAGIC = b"SQLite format 3\x00"


class DbError(RuntimeError):
    pass


def _resolve(project: Path, db_path: str) -> Path:
    """A real SQLite file inside the sandbox copy (no symlinks, no way out of the copy)."""
    sandbox = sandbox_path(project).resolve()
    path = (sandbox / db_path).resolve()
    if not path.is_relative_to(sandbox):
        raise DbError("Solo se aceptan bases de datos dentro de la copia aislada (ver `code-police paths`).")
    try:
        info = os.lstat(sandbox / db_path)
    except OSError:
        raise DbError(f"No existe {db_path} en la copia aislada.") from None
    if not stat.S_ISREG(info.st_mode):
        raise DbError(f"{db_path} no es un archivo normal (¿un enlace simbólico?).")
    with open(path, "rb") as fh:
        if fh.read(16) != SQLITE_MAGIC:
            raise DbError(f"{db_path} no es una base de datos SQLite.")
    return path


def _snapshot_path(project: Path, name: str) -> Path:
    safe = "".join(c for c in name if c.isalnum() or c in "-_") or "base"
    return ensure_private_dir(run_dir(project) / "db") / f"{safe}.sqlite"


def _connect(path: Path) -> closing:
    return closing(sqlite3.connect(path, timeout=LOCK_TIMEOUT_SECONDS))


def _check_not_locked(path: Path) -> None:
    """Fail fast (instead of waiting forever) if the running app holds a write lock."""
    with _connect(path) as conn:
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.rollback()
        except sqlite3.OperationalError as exc:
            raise DbError(
                "La app tiene la base de datos bloqueada (una transacción sin terminar). "
                "Ejecuta `code-police stop` y vuelve a intentarlo."
            ) from exc
        except sqlite3.DatabaseError as exc:
            raise DbError(f"{path.name} no es una base de datos SQLite válida ({exc}).") from None


def _pending_transaction(path: Path) -> bool:
    """A non-empty rollback journal or WAL file means writes not yet in the main file."""
    for suffix in ("-journal", "-wal"):
        extra = path.with_name(path.name + suffix)
        if extra.is_file() and extra.stat().st_size > 0:
            return True
    return False


def _copy(src: Path, dst: Path) -> None:
    try:
        with _connect(src) as source, _connect(dst) as target:
            source.backup(target)  # consistent copy even if the app has it open
    except sqlite3.Error as exc:
        raise DbError(f"No se pudo copiar la base de datos: {exc}") from None


def snapshot(project: Path, db_path: str, name: str = "base") -> Path:
    src = _resolve(project, db_path)
    _check_not_locked(src)
    dst = _snapshot_path(project, name)
    _copy(src, dst)
    os.chmod(dst, 0o600)
    return dst


def restore(project: Path, db_path: str, name: str = "base") -> None:
    dst = _resolve(project, db_path)
    src = _snapshot_path(project, name)
    if not src.is_file():
        raise DbError(f"No hay snapshot llamado {name!r}.")
    _check_not_locked(dst)
    _copy(src, dst)


def _tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    return [r[0] for r in rows]


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _rows_by_key(conn: sqlite3.Connection, table: str) -> tuple[list[str], dict[tuple, tuple]]:
    info = conn.execute(f"PRAGMA table_info({_quote(table)})").fetchall()
    columns = [c[1] for c in info]
    pk = [c[1] for c in sorted(info, key=lambda c: c[5]) if c[5] > 0]
    if pk:
        key_idx = [columns.index(c) for c in pk]
        rows = conn.execute(f"SELECT * FROM {_quote(table)}").fetchall()
        return columns, {tuple(r[i] for i in key_idx): r for r in rows}
    rows = conn.execute(f"SELECT rowid, * FROM {_quote(table)}").fetchall()
    return columns, {(r[0],): r[1:] for r in rows}


def _show(columns: list[str], row: tuple) -> dict:
    """A row as shown to the agent: secret columns hidden, and secrets inside other text values masked."""
    def value(column: str, v):
        if is_secret_name(column) and v is not None:
            return HIDDEN
        return safe_line(v, 300) if isinstance(v, str) else v
    return {clean_text(str(c)): value(c, v) for c, v in zip(columns, row)}


def _listing(rows: list, label: str, entry: dict) -> None:
    if rows:
        entry[f"{label}_total"] = len(rows)
        entry[label] = rows[:MAX_ROWS_SHOWN]
        if len(rows) > MAX_ROWS_SHOWN:
            entry[f"{label}_truncated"] = True


def _table_changes(cols_old: list[str], old: dict, cols_new: list[str], new: dict) -> dict | None:
    added = [_show(cols_new, new[k]) for k in sorted(set(new) - set(old), key=repr)]
    removed = [_show(cols_old, old[k]) for k in sorted(set(old) - set(new), key=repr)]
    modified = []
    for k in sorted(set(old) & set(new), key=repr):
        a, b = dict(zip(cols_old, old[k])), dict(zip(cols_new, new[k]))
        changed = {}
        for col in dict.fromkeys(cols_old + cols_new):
            if a.get(col) != b.get(col):
                changed[col] = HIDDEN_CHANGED if is_secret_name(col) else [a.get(col), b.get(col)]
        if changed:
            modified.append({"key": list(k), "changed": changed})
    if not (added or removed or modified or cols_old != cols_new):
        return None
    entry: dict = {"before": len(old), "after": len(new)}
    if cols_old != cols_new:
        entry["columns_added"] = [c for c in cols_new if c not in cols_old]
        entry["columns_removed"] = [c for c in cols_old if c not in cols_new]
    _listing(added, "added", entry)
    _listing(removed, "removed", entry)
    _listing(modified, "modified", entry)
    return entry


def diff(project: Path, db_path: str, name: str = "base") -> dict:
    """Changes between the snapshot and the current test database, row by row.

    Rows are matched by primary key; modified rows list only the columns that
    changed. Columns that hold secrets (passwords, hashes, tokens) never show
    their values, only whether they changed. Lists are cut at 10 rows; the
    ``*_total`` counts are always complete.
    """
    current = _resolve(project, db_path)
    base = _snapshot_path(project, name)
    if not base.is_file():
        raise DbError(f"No hay snapshot llamado {name!r}.")
    try:
        with _connect(base) as before, _connect(current) as after:
            tables_before, tables_after = set(_tables(before)), set(_tables(after))
            result: dict = {"tables_added": sorted(tables_after - tables_before),
                            "tables_removed": sorted(tables_before - tables_after), "changes": {}}
            if _pending_transaction(current):
                result["warning"] = ("Hay una transacción sin terminar en la base (archivo -journal/-wal): "
                                     "lo que muestra el diff es solo lo ya guardado.")
            for table in sorted(tables_before & tables_after):
                entry = _table_changes(*_rows_by_key(before, table), *_rows_by_key(after, table))
                if entry:
                    result["changes"][table] = entry
    except sqlite3.Error as exc:
        raise DbError(f"No se pudo leer la base de datos: {exc}") from None
    return result


# Tables that usually make the app contact other machines (webhooks, mail, callbacks…).
_OUTBOUND_TABLE = re.compile(r"webhook|smtp|mail_?server|integration|callback|notification_channel|outbound",
                             re.IGNORECASE)
_MAX_DBS_CHECKED = 50


def _sqlite_files(root: Path):
    found = 0
    for path in iter_files(root):
        if (read_regular(path, 16) or b"") != SQLITE_MAGIC:  # regular files only, by content
            continue
        yield path
        found += 1
        if found >= _MAX_DBS_CHECKED:
            return


MAX_QUERY_ROWS = 50
# A query may only read: no ATTACH (it could open the real database or any file), no writes, no settings.
_READ_ONLY_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}


def _read_only(action, *_args):
    return sqlite3.SQLITE_OK if action in _READ_ONLY_ACTIONS else sqlite3.SQLITE_DENY


def query(project: Path, db_path: str, sql: str) -> dict:
    """Read-only query on the test database in the copy: secret columns hidden, other values masked."""
    path = _resolve(project, db_path)
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=LOCK_TIMEOUT_SECONDS)) as conn:
            conn.set_authorizer(_read_only)
            cursor = conn.execute(sql)
            columns = [d[0] for d in cursor.description or []]
            rows = cursor.fetchmany(MAX_QUERY_ROWS + 1)
    except sqlite3.DatabaseError as exc:
        raise DbError(f"Consulta rechazada o inválida ({exc}). Solo se permiten consultas de lectura "
                      "(SELECT).") from None
    shown = [_show(columns, row) for row in rows[:MAX_QUERY_ROWS]]
    return {"columns": [clean_text(str(c)) for c in columns], "rows": shown,
            "truncated": len(rows) > MAX_QUERY_ROWS}


def summarize(changes: dict) -> dict:
    """A diff reduced to counts per table: enough to see what an attack changed, at a fraction of the tokens."""
    return {"tables_added": changes.get("tables_added", []), "tables_removed": changes.get("tables_removed", []),
            "changes": {table: {k: v for k, v in entry.items() if k.endswith("_total")}
                        for table, entry in (changes.get("changes") or {}).items()}}


# Whole words of the column name: webhook_url, callback, smtp_host… but not security_question or description.
_URL_COLUMN = re.compile(r"(?:^|_)(?:urls?|uris?|endpoints?|callbacks?|webhooks?|hosts?|hostname|servers?)(?:$|_)",
                         re.IGNORECASE)
_ENABLED_COLUMN = re.compile(r"^(is_)?(active|enabled)$", re.IGNORECASE)
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DISABLED_URL = "http://127.0.0.1:9/code-police-desactivado"  # port 9 (discard): nothing answers


def _neutral_value(column: str, value: object, outbound_table: bool) -> str | None:
    """The harmless replacement for an address that points off this machine, or None if it is fine."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if "://" in text:
        try:
            host = (urlsplit(text).hostname or "").lower()
        except ValueError:
            return DISABLED_URL
        return None if host in _LOOPBACK_HOSTS else DISABLED_URL
    if outbound_table and re.search(r"host|server", column, re.IGNORECASE) and text.lower() not in _LOOPBACK_HOSTS:
        return "127.0.0.1"  # e.g. an SMTP server name
    return None


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [row[1] for row in conn.execute(f"PRAGMA table_info({_quote(table)})")]


def _external_rows(conn: sqlite3.Connection, table: str) -> list[tuple[int, dict[str, str]]]:
    """(rowid, {column: replacement}) for every row with an address off this machine."""
    outbound = bool(_OUTBOUND_TABLE.search(table))
    url_cols = [c for c in _columns(conn, table) if _URL_COLUMN.search(c)]
    if not url_cols:
        return []
    try:
        rows = conn.execute(f"SELECT rowid, {', '.join(_quote(c) for c in url_cols)} FROM {_quote(table)}").fetchall()
    except sqlite3.OperationalError:  # WITHOUT ROWID tables
        return []
    found = []
    for rowid, *values in rows:
        updates = {c: new for c, v in zip(url_cols, values) if (new := _neutral_value(c, v, outbound)) is not None}
        if updates:
            found.append((rowid, updates))
    return found


def disable_outbound(project: Path, db_path: str) -> dict:
    """Point every address that leaves this machine to a dead local port, and switch off outbound integrations.

    Only for the test database inside the sandbox copy: run it before the snapshot, so no attack makes the
    app send webhooks, e-mail or link previews to real servers. Rows are changed, never deleted.
    """
    path = _resolve(project, db_path)
    _check_not_locked(path)
    changed: dict[str, dict[str, int]] = {}
    with _connect(path) as conn:
        for table in _tables(conn):
            rows = _external_rows(conn, table)
            for rowid, updates in rows:
                assignments = ", ".join(f"{_quote(c)} = ?" for c in updates)
                conn.execute(f"UPDATE {_quote(table)} SET {assignments} WHERE rowid = ?", [*updates.values(), rowid])
            switched_off = 0
            if _OUTBOUND_TABLE.search(table):
                for column in (c for c in _columns(conn, table) if _ENABLED_COLUMN.match(c)):
                    switched_off += conn.execute(
                        f"UPDATE {_quote(table)} SET {_quote(column)} = 0 WHERE {_quote(column)} != 0").rowcount
            if rows or switched_off:
                changed[table] = {"addresses_neutralized": len(rows), "switched_off": switched_off}
        conn.commit()
    rel = path.relative_to(sandbox_path(project).resolve()).as_posix()  # the same file, not one with its name
    return {"replacement_url": DISABLED_URL, "changed": changed,
            "remaining": [o for o in outbound_integrations(project) if o["db"] == rel]}


def outbound_integrations(project: Path) -> list[dict]:
    """Rows in the sandbox's test databases that could make the app contact other machines.

    In tables named like integrations (webhooks, SMTP…), rows count unless all their addresses are local;
    in any other table, rows count when a URL column points off this machine.
    """
    sandbox = sandbox_path(project)
    if not sandbox.is_dir():
        return []
    result = []
    for path in _sqlite_files(sandbox):
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=LOCK_TIMEOUT_SECONDS)) as conn:
                for table in _tables(conn):
                    has_urls = any(_URL_COLUMN.search(c) for c in _columns(conn, table))
                    if has_urls:
                        rows = len(_external_rows(conn, table))
                    elif _OUTBOUND_TABLE.search(table):
                        rows = conn.execute(f"SELECT COUNT(*) FROM {_quote(table)}").fetchone()[0]
                    else:
                        rows = 0
                    if rows:
                        result.append({"db": path.relative_to(sandbox).as_posix(), "table": table, "rows": rows})
        except sqlite3.Error:
            continue
    return result
