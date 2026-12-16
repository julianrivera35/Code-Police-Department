"""Install and uninstall the Code Police skill into agent skill folders.

Safety rules:
- Every installed folder carries a marker file. We only overwrite or delete a
  folder that has our marker, so a skill someone else named "code-police" is
  never touched (unless the user passes --force to install).
- Installs are atomic: files are copied to a temporary sibling folder first and
  swapped in at the end, so an interrupted install never leaves half a skill.
- SKILL.md gets this environment's Python, for computers that block the
  `code-police` launcher pipx creates (it has no signature).
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from code_police import __version__
from code_police.paths import is_link
from code_police.platforms import Platform

MARKER = ".code-police-install.json"
SKILL_SOURCE = Path(__file__).parent / "skill"
PYTHON_PLACEHOLDER = "{{CODE_POLICE_PYTHON}}"


class InstallError(Exception):
    pass


@dataclass
class Result:
    platform: Platform
    path: Path
    action: str  # "installed", "updated", "removed", "absent"


def _is_ours(path: Path) -> bool:
    return (path / MARKER).is_file()


def skill_python(executable: Path, home: Path) -> str:
    """The Python that runs Code Police, as the skill shows it: ~ for the home folder, so no user name is in it."""
    try:
        return "~/" + executable.relative_to(home).as_posix()
    except ValueError:
        return executable.as_posix()


def _write_python(skill: Path) -> None:
    text = skill.read_bytes().decode("utf-8")
    python = skill_python(Path(sys.executable or "python3"), Path.home())
    skill.write_bytes(text.replace(PYTHON_PLACEHOLDER, python).encode("utf-8"))


def install_skill(platform: Platform, dest: Path, *, force: bool = False) -> Result:
    if is_link(dest):
        raise InstallError(f"{dest} es un enlace simbólico; no se modifica por seguridad.")
    existed = dest.exists()
    if existed and not _is_ours(dest) and not force:
        raise InstallError(
            f"{dest} ya existe y no fue instalado por Code Police. "
            "No se sobrescribe; usa --force si estás seguro."
        )

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".code-police-", dir=dest.parent))
    try:
        staged = tmp / "skill"
        shutil.copytree(SKILL_SOURCE, staged)
        _write_python(staged / "SKILL.md")
        (staged / MARKER).write_text(
            json.dumps({"tool": "code-police", "version": __version__, "platform": platform.key}, indent=2)
            + "\n",
            encoding="utf-8",
        )
        if existed:
            old = tmp / "old"
            dest.rename(old)
        staged.rename(dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return Result(platform, dest, "updated" if existed else "installed")


def uninstall_skill(platform: Platform, dest: Path) -> Result:
    if is_link(dest):
        raise InstallError(f"{dest} es un enlace simbólico; no se borra por seguridad.")
    if not dest.exists():
        return Result(platform, dest, "absent")
    if not _is_ours(dest):
        raise InstallError(f"{dest} no fue instalado por Code Police; no se borra.")
    shutil.rmtree(dest)
    return Result(platform, dest, "removed")
