"""The isolated copy of the project that the app runs from during attacks.

It lives in the run directory, outside the project, so nothing the app does can
reach the real project by walking up folders. It leaves out:

- credentials and keys (``.env*`` except examples, ``*.pem``, ``*.key``,
  ``config/master.key``, service-account files, …), detected by name and content;
- local databases and dumps (by name and by SQLite signature);
- user content folders (``instance/``, ``uploads/``, ``media/``…), recreated empty;
- symlinks that point outside the project, replaced by nothing;
- dependency folders: they are not copied, the app uses the project's ones by
  absolute path (``node_modules`` is linked, and shared: say so in the report).

The copy is built next to the old one and swapped in with renames, so a failure
never leaves a half-built copy or loses data kept with ``--keep``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import time
from pathlib import Path

from code_police.paths import (
    SKIP_DIRS,
    atomic_write,
    ensure_private_dir,
    is_link,
    is_link_info,
    is_virtualenv,
    other_worktrees,
    read_regular,
    run_dir,
)

SANDBOX = "sandbox"
MANIFEST = ".code-police-sandbox.json"
PREVIOUS_DIR = "anterior"
TEST_DATA_DIR = "datos-prueba"  # random passwords, login forms: kept by `sandbox --keep`, archived by a fresh copy
KEPT_PREVIOUS = 3
# What Code Police itself keeps in the run folder. Anything else (test credentials, scripts, snapshots of the
# old copy) belongs to an earlier test session and is moved aside when a fresh copy is built.
# The apps' folders (appserver), the local Supabase's state and home (supabase_local) and the test database's
# (localdb) stay too: without their state, `stop` could not stop apps or remove containers that are still running.
_RUN_ENTRIES = {SANDBOX, "home", "tmp", "netguard", "service.log", "service.json", PREVIOUS_DIR, "apps",
                "supabase-local.json", "supabase-home", "base-de-prueba.json", "base-de-prueba-relevo.cfg",
                "docker-home"}

USER_CONTENT_DIRS = frozenset({"uploads", "upload", "media", "storage", "user_uploads", "user-uploads",
                               "attachments", "instance"})
LINKED_DIRS = frozenset({"node_modules"})
# Skipped without notice: dependencies and caches. Other skipped folders (dist, build, vendor…) are listed.
_EXPECTED_SKIPS = frozenset({"node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
                             ".ruff_cache", ".tox", "code-police-out", "graphify-out", ".claude", ".codex", ".agents"})

_PRIVATE_NAMES = frozenset({".envrc", ".npmrc", ".pypirc", ".netrc", "credentials.json", "master.key",
                            "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".git-credentials"})
_PRIVATE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".db", ".db3", ".s3db", ".sqlite",
                     ".sqlite3", ".dump", ".bak", "-journal", "-wal", "-shm")
# A .sql file is code (migrations, schema, seed) unless it is a database dump, which may hold real data: named as
# one, or written by pg_dump, mysqldump or SQLite's .dump.
_DUMP_NAME = re.compile(r"dump|backup|respaldo")
_DUMP_CONTENT = re.compile(rb"-- (?:PostgreSQL database|MySQL|MariaDB) dump|-- Dumped from database|"
                           rb"^COPY [^\n]+ FROM stdin;|^PRAGMA foreign_keys=OFF;\s+BEGIN TRANSACTION;", re.MULTILINE)
_DUMP_SNIFF_BYTES = 64 * 1024
# Version-control metadata, as a folder or as a pointer file (`.git` in a worktree or submodule):
# a command run in the copy must never reach the user's real repository.
_VCS_NAMES = frozenset({".git", ".hg", ".svn", ".bzr", "_darcs", ".gitmodules"})
_ENV_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})
_SNIFF_BYTES = 4096
_SNIFF_MAX_SIZE = 5 * 1024 * 1024


class SandboxError(RuntimeError):
    pass


def sandbox_path(project: Path) -> Path:
    return run_dir(project) / SANDBOX


def test_data_dir(project: Path) -> Path:
    return ensure_private_dir(run_dir(project) / TEST_DATA_DIR)


# secrets.yml, .secrets.toml, client_secret.json, credentials, aws-credentials.ini, prod.env…
_SECRET_FILE = re.compile(r"^(?:\.?secrets?|\.?credentials?|.*[_.-](?:secrets?|credentials?))"
                          r"(?:\.(?:ya?ml|json|toml|ini|cfg|conf|env|properties|txt))?$")
_CONFIG_SUFFIXES = (".ini", ".cfg", ".conf", ".yml", ".yaml", ".toml", ".json", ".properties", ".xml")
# Inside a config file: a URL with a password, a live key, a private key.
_SECRET_CONTENT = re.compile(rb"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@'\"]*:[^\s@/'\"]+@|sk_live_|rk_live_|"
                             rb"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[bpa]-[A-Za-z0-9-]{10,}|glpat-|"
                             rb"PRIVATE KEY-----")
_CONFIG_SNIFF_BYTES = 256 * 1024


def is_private_name(name: str) -> bool:
    lower = name.lower()
    if lower in _ENV_EXAMPLES or lower.endswith((".example", ".sample", ".template", ".dist")):
        return False
    if lower.startswith(".env") or lower.endswith(".env"):
        return True
    if _SECRET_FILE.match(lower):
        return True
    if lower in _PRIVATE_NAMES or lower.startswith("service-account") or lower.startswith("id_rsa"):
        return True
    return lower.endswith(_PRIVATE_SUFFIXES)


def is_sql_dump(path: Path) -> bool:
    if path.suffix.lower() != ".sql":
        return False
    return bool(_DUMP_NAME.search(path.name.lower())
                or _DUMP_CONTENT.search(read_regular(path, _DUMP_SNIFF_BYTES) or b""))


def _is_private_content(path: Path) -> bool:
    """SQLite files, database dumps and private keys, whatever they are called; config files holding passwords or
    live keys."""
    try:
        if os.lstat(path).st_size > _SNIFF_MAX_SIZE:
            head = read_regular(path, 16) or b""
            return head.startswith(b"SQLite format 3\x00") or path.suffix.lower() == ".sql"  # that big: data
    except OSError:
        return False
    head = read_regular(path, _SNIFF_BYTES) or b""
    if head.startswith(b"SQLite format 3\x00") or b"PRIVATE KEY-----" in head or is_sql_dump(path):
        return True
    if path.suffix.lower() in _CONFIG_SUFFIXES:
        return bool(_SECRET_CONTENT.search(read_regular(path, _CONFIG_SNIFF_BYTES) or b""))
    return False


def _escapes(link: Path, project: Path) -> bool:
    try:
        target = link.resolve(strict=False)
    except (OSError, RuntimeError):
        return True
    return not target.is_relative_to(project)


def _copy_tree(project: Path, dest: Path) -> dict[str, list[str]]:
    """Copy the project into ``dest`` (which must not exist). Returns what was left out."""
    left_out: dict[str, list[str]] = {"emptied": [], "private": [], "external_links": [], "special": [],
                                      "not_copied": [], "links_copied": []}
    # Symlinks inside the project are recreated in the copy pointing to the copy, never to the real project.
    links: list[tuple[str, str]] = []
    others = other_worktrees(project)  # another branch's checkout, not this project

    def ignore(directory: str, names: list[str]) -> set[str]:
        here = Path(directory)
        skipped: set[str] = set()
        for name in names:
            path = here / name
            rel = path.relative_to(project).as_posix()
            if rel in others:
                skipped.add(name)
                continue
            try:
                info = os.lstat(path)
            except OSError:
                skipped.add(name)
                continue
            if name in _VCS_NAMES:
                skipped.add(name)
            elif name in SKIP_DIRS and stat.S_ISDIR(info.st_mode):
                skipped.add(name)
                if name not in _EXPECTED_SKIPS:
                    left_out["not_copied"].append(rel)
            elif is_link_info(info):  # a symlink, or a junction on Windows
                skipped.add(name)
                if _escapes(path, project):
                    left_out["external_links"].append(rel)
                    continue
                target = path.resolve(strict=False)
                if (is_private_name(name) or is_private_name(target.name)
                        or (target.is_file() and _is_private_content(target))):
                    left_out["private"].append(rel)
                else:
                    links.append((rel, target.relative_to(project).as_posix()))
            elif stat.S_ISDIR(info.st_mode):
                if is_virtualenv(path):
                    skipped.add(name)  # any virtualenv, whatever its name: the app runs the project's own one
                elif name.lower() in USER_CONTENT_DIRS:
                    skipped.add(name)
                    left_out["emptied"].append(rel)
            elif not stat.S_ISREG(info.st_mode):
                skipped.add(name)
                left_out["special"].append(rel)
            elif is_private_name(name) or _is_private_content(path):
                skipped.add(name)
                left_out["private"].append(rel)
        return skipped

    shutil.copytree(project, dest, ignore=ignore, symlinks=True)
    for rel in left_out["emptied"]:
        (dest / rel).mkdir(parents=True, exist_ok=True)
    for rel, target in links:
        if _recreate_link(dest / rel, dest / target):
            left_out["links_copied"].append(rel)
    for name in LINKED_DIRS:
        if (project / name).is_dir() and not is_link(project / name) and not _link_dir(dest / name, project / name):
            left_out["not_copied"].append(name)
    return left_out


def _recreate_link(link: Path, target: Path) -> bool:
    """A link inside the copy, pointing inside the copy. Where the system refuses links (Windows without the
    symlink privilege), a copy of what it points to instead: returns True then."""
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(os.path.relpath(target, link.parent), target_is_directory=target.is_dir())
        return False
    except OSError:
        pass
    if target.is_dir() and not link.resolve().is_relative_to(target.resolve()):  # never a folder into itself
        shutil.copytree(target, link, symlinks=True)
        return True
    if target.is_file():
        shutil.copy2(target, link)
        return True
    return False  # it pointed to something left out of the copy: nothing to put there


def _link_dir(link: Path, target: Path) -> bool:
    """``link`` pointing to the real ``target`` folder (dependencies, shared on purpose). On Windows, a junction
    when symlinks are not allowed: it needs no privilege, and ``shutil.rmtree`` removes it without touching
    what it points to."""
    try:
        link.symlink_to(target, target_is_directory=True)
        return True
    except OSError:
        if sys.platform != "win32":
            return False
    try:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
        return True
    except (ImportError, AttributeError, OSError):
        return False


def _validate_keep(old: Path, keep: list[str]) -> list[str]:
    """Each kept path must exist inside the old copy, through real directories only."""
    clean = []
    for rel in keep:
        parts = Path(rel).parts
        if not parts or Path(rel).is_absolute() or ".." in parts or rel in (".", "./"):
            raise SandboxError(f"No se puede conservar {rel!r}: debe ser una ruta dentro de la copia.")
        current = old
        for part in parts:
            current = current / part
            try:
                if is_link_info(os.lstat(current)):
                    raise SandboxError(f"No se puede conservar {rel!r}: pasa por un enlace simbólico.")
            except FileNotFoundError:
                raise SandboxError(f"No se puede conservar {rel!r}: no existe en la copia aislada.") from None
        clean.append(Path(*parts).as_posix())
    return clean


def make_sandbox(project: Path, keep: list[str] | None = None, *, app_running: bool = False) -> Path:
    """Build a fresh copy of ``project``; optionally carry ``keep`` paths over from the previous one."""
    if app_running:
        raise SandboxError("La app de prueba sigue corriendo desde la copia: ejecuta `code-police stop` antes.")
    project = project.resolve()
    base = run_dir(project)
    current = base / SANDBOX
    new = base / f"{SANDBOX}.new"
    old = base / f"{SANDBOX}.old"
    if not current.exists() and old.is_dir():
        old.rename(current)  # an earlier swap was interrupted: the previous copy (and what --keep protects) comes back
    keep_paths = _validate_keep(current, keep or []) if keep else []

    for leftover in (new, old):
        if leftover.exists():
            shutil.rmtree(leftover)
    try:
        left_out = _copy_tree(project, new)
        for rel in keep_paths:
            src, dst = current / rel, new / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_dir() and not is_link(dst):
                shutil.rmtree(dst)
            elif dst.exists() or is_link(dst):
                dst.unlink()
            if src.is_dir():
                shutil.copytree(src, dst, symlinks=True)
            else:
                shutil.copy2(src, dst, follow_symlinks=False)
        manifest = {"project": str(project), "kept": keep_paths, **left_out}
        atomic_write(new / MANIFEST, json.dumps(manifest, indent=2) + "\n")
    except BaseException:
        shutil.rmtree(new, ignore_errors=True)
        raise

    if current.exists():
        current.rename(old)
    new.rename(current)
    shutil.rmtree(old, ignore_errors=True)
    os.chmod(current, 0o700)
    archived = _archive_previous_session(base, continuing=bool(keep_paths))
    if archived:
        data = json.loads(read_regular(current / MANIFEST, 1_000_000) or b"{}")
        data["archived_previous"] = str(archived)
        atomic_write(current / MANIFEST, json.dumps(data, indent=2) + "\n")
    return current


def _archive_previous_session(base: Path, continuing: bool) -> Path | None:
    """Move what an earlier test session left in the run folder to ``anterior/<stamp>/``.

    Old test credentials, scripts or snapshots of a previous copy must not be picked up by mistake.
    Only the last few archives are kept.
    """
    # `sandbox --keep` continues the same session: its snapshots and test data stay where they are.
    entries = [e for e in base.iterdir() if e.name not in _RUN_ENTRIES and not e.name.startswith(f"{SANDBOX}.")
               and not (continuing and e.name in ("db", TEST_DATA_DIR))]
    if not entries:
        return None
    archive_root = base / PREVIOUS_DIR
    archive_root.mkdir(mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = archive_root / stamp
    n = 1
    while target.exists():
        n += 1
        target = archive_root / f"{stamp}-{n}"
    target.mkdir(mode=0o700)
    for entry in entries:
        entry.rename(target / entry.name)
    for old in sorted(p for p in archive_root.iterdir() if p.is_dir())[:-KEPT_PREVIOUS]:
        shutil.rmtree(old, ignore_errors=True)
    return target


def manifest(sandbox: Path) -> dict:
    data = read_regular(sandbox / MANIFEST, 1_000_000)
    return json.loads(data) if data else {}

