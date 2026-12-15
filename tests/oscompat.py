"""What some tests need from the operating system, with a clear skip where it is missing (Windows)."""

import sys
from pathlib import Path

import pytest


def shell_tool(path: Path, script: str) -> Path:
    """A fake command-line tool (a scanner, graphify…) written as a shell script: POSIX only."""
    if sys.platform == "win32":
        pytest.skip("the fake tools of this test are shell scripts")
    path.write_text(script)
    path.chmod(0o755)
    return path


def symlink(link: Path, target, *, directory: bool = False) -> None:
    """``link`` -> ``target``, or skip where the user may not create symlinks (Windows without developer mode)."""
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("this system does not let the user create symlinks")
