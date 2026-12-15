"""What some tests need from the operating system, made the same on macOS, Linux and Windows."""

import os
import sys
from pathlib import Path

import pytest


def fake_tool(path: Path, source: str) -> Path:
    """A fake command-line tool (a scanner, graphify…) written in Python, run like the real one.

    On macOS and Linux, an executable script. On Windows, where Code Police only runs ``.exe`` tools, a real
    ``.exe`` launcher (the kind pip makes for console scripts) that runs the script. Returns the program's path.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        path.write_text(f"#!{sys.executable}\n{source}")
        path.chmod(0o755)
        return path
    try:
        from pip._vendor.distlib.scripts import ScriptMaker
    except ImportError:
        pytest.skip("pip's launcher builder is needed to make a fake .exe tool")
    source_dir = path.parent / f".{path.name}-fuente"
    source_dir.mkdir(exist_ok=True)
    (source_dir / f"{path.name}.py").write_text(f"#!python\n{source}")
    maker = ScriptMaker(str(source_dir), str(path.parent))
    maker.executable = sys.executable
    maker.make(f"{path.name}.py")
    exe = path.with_name(path.name + ".exe")
    assert exe.is_file(), f"the launcher was not created: {sorted(p.name for p in path.parent.iterdir())}"
    return exe


def system_path() -> str:
    """PATH with only the system folders: no scanner or graphify the developer may have installed."""
    if sys.platform == "win32":
        return str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32")
    return os.pathsep.join(("/usr/bin", "/bin"))


def path_with(folder: Path) -> str:
    """PATH with ``folder`` first, then the system folders."""
    return os.pathsep.join((str(folder), system_path()))


def symlink(link: Path, target, *, directory: bool = False) -> None:
    """``link`` -> ``target``, or skip where the user may not create symlinks (Windows without developer mode)."""
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("this system does not let the user create symlinks")
