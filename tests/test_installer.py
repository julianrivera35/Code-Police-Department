import json
import subprocess
import sys
from pathlib import Path

import pytest
from oscompat import symlink

from code_police import cli
from code_police.installer import (
    MARKER,
    PYTHON_PLACEHOLDER,
    InstallError,
    install_skill,
    skill_python,
    uninstall_skill,
)
from code_police.platforms import PLATFORMS, get_platform


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(cli, "_home", lambda: home)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    return home


def test_install_copies_skill_and_marker(tmp_path):
    dest = tmp_path / "skills" / "code-police"
    result = install_skill(get_platform("claude"), dest)

    assert result.action == "installed"
    skill = (dest / "SKILL.md").read_text(encoding="utf-8")
    assert skill.startswith("---\nname: code-police\n")
    # Code Police's own Python, for computers that block the launcher pipx creates.
    assert PYTHON_PLACEHOLDER not in skill and " -I -m code_police" in skill
    assert (dest / "references" / "local-only.md").is_file()
    assert (dest / "references" / "checklist.md").is_file()
    assert json.loads((dest / MARKER).read_text())["platform"] == "claude"
    # No temporary folders left behind.
    assert sorted(p.name for p in dest.parent.iterdir()) == ["code-police"]


def test_reinstall_updates_and_replaces_stale_files(tmp_path):
    dest = tmp_path / "code-police"
    install_skill(get_platform("claude"), dest)
    (dest / "stale.md").write_text("old")

    result = install_skill(get_platform("claude"), dest)

    assert result.action == "updated"
    assert not (dest / "stale.md").exists()
    assert sorted(p.name for p in dest.parent.iterdir()) == ["code-police"]


def test_install_refuses_foreign_folder_without_force(tmp_path):
    dest = tmp_path / "code-police"
    dest.mkdir()
    (dest / "SKILL.md").write_text("someone else's skill")

    with pytest.raises(InstallError):
        install_skill(get_platform("claude"), dest)
    assert (dest / "SKILL.md").read_text() == "someone else's skill"

    install_skill(get_platform("claude"), dest, force=True)
    assert (dest / MARKER).is_file()


def test_uninstall_only_removes_our_folder(tmp_path):
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    with pytest.raises(InstallError):
        uninstall_skill(get_platform("claude"), foreign)
    assert foreign.exists()

    ours = tmp_path / "ours"
    install_skill(get_platform("claude"), ours)
    assert uninstall_skill(get_platform("claude"), ours).action == "removed"
    assert not ours.exists()

    assert uninstall_skill(get_platform("claude"), ours).action == "absent"


def test_symlinked_destination_is_refused(tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = tmp_path / "code-police"
    symlink(link, target, directory=True)

    with pytest.raises(InstallError):
        install_skill(get_platform("claude"), link, force=True)
    with pytest.raises(InstallError):
        uninstall_skill(get_platform("claude"), link)


def test_cli_install_defaults_to_claude_when_nothing_detected(home, capsys):
    assert cli.main(["install"]) == 0
    assert (home / ".claude" / "skills" / "code-police" / "SKILL.md").is_file()
    assert not (home / ".codex").exists()
    assert "/code-police" in capsys.readouterr().out


def test_cli_install_targets_detected_agents(home):
    (home / ".claude").mkdir()
    (home / ".codex").mkdir()

    assert cli.main(["install"]) == 0

    assert (home / ".claude" / "skills" / "code-police" / "SKILL.md").is_file()
    assert (home / ".codex" / "skills" / "code-police" / "SKILL.md").is_file()


def test_cli_respects_config_dir_env(home, tmp_path, monkeypatch):
    custom = tmp_path / "custom-codex"
    monkeypatch.setenv("CODEX_HOME", str(custom))

    assert cli.main(["install", "--platform", "codex"]) == 0
    assert (custom / "skills" / "code-police" / "SKILL.md").is_file()


def test_cli_project_install_and_uninstall(home, tmp_path):
    project = tmp_path / "proj"
    project.mkdir()

    assert cli.main(["install", "--all", "--project", str(project)]) == 0
    for platform in PLATFORMS.values():
        assert (platform.project_skill_dir(project) / "SKILL.md").is_file()
    assert not (home / ".claude").exists()

    assert cli.main(["uninstall", "--all", "--project", str(project)]) == 0
    for platform in PLATFORMS.values():
        assert not platform.project_skill_dir(project).exists()


def test_cli_install_reports_failure_for_foreign_folder(home, capsys):
    foreign = home / ".claude" / "skills" / "code-police"
    foreign.mkdir(parents=True)

    assert cli.main(["install", "--platform", "claude"]) == 2  # refused: a clear message, exit 2
    assert "no fue instalado por Code Police" in capsys.readouterr().err


def test_cli_rejects_all_with_platform(home):
    assert cli.main(["install", "--all", "--platform", "claude"]) == 2


def test_unknown_platform_rejected():
    with pytest.raises(ValueError):
        get_platform("nope")
    with pytest.raises(SystemExit):
        cli.main(["install", "--platform", "nope"])


def test_skill_frontmatter_name_matches_folder():
    skill = Path(cli.__file__).parent / "skill" / "SKILL.md"
    first_lines = skill.read_text(encoding="utf-8").splitlines()[:3]
    assert first_lines[0] == "---"
    assert first_lines[1] == "name: code-police"
    assert first_lines[2].startswith("description: ")


def test_skill_python_hides_the_home_folder(tmp_path):
    home = tmp_path / "home"
    venv_python = home / "pipx" / "venvs" / "code-police" / "Scripts" / "python.exe"
    assert skill_python(venv_python, home) == "~/pipx/venvs/code-police/Scripts/python.exe"
    elsewhere = tmp_path / "opt" / "python3"
    assert skill_python(elsewhere, home) == elsewhere.as_posix()


def test_module_run_does_not_load_the_projects_files(tmp_path):
    # The skill's fallback runs from the project folder: -I keeps a planted json.py from running as code.
    (tmp_path / "json.py").write_text("open('cargado', 'w').close()\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, "-I", "-m", "code_police", "--help"], cwd=tmp_path,
                          capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0 and "code-police" in proc.stdout
    assert not (tmp_path / "cargado").exists()
