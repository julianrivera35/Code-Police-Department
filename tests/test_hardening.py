"""A reviewed repository is untrusted: it must not run code or steer the tool's file writes."""

import os
import subprocess
import sys

import pytest
from oscompat import fake_tool, path_with, symlink

from code_police import cli
from code_police.paths import _tracked_by_git, find_tool, real_subdir, run_git


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def test_repo_git_config_cannot_run_programs(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "a.txt").write_text("x")
    git(repo, "add", ".")
    git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x")
    marker = tmp_path / "pwned"
    git(repo, "config", "core.fsmonitor", f"touch {marker}; false")  # planted after setup
    assert _tracked_by_git(repo, "a.txt")
    assert run_git(repo, "status", "--short").returncode == 0
    assert not marker.exists()


def test_tools_inside_the_repository_are_never_used_even_from_a_subfolder(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "src").mkdir()
    planted = repo / "node_modules" / ".bin"
    planted.mkdir(parents=True)
    tool = planted / "gitleaks"
    fake_tool(tool, "open('pwned', 'w').close()\n")
    monkeypatch.setenv("PATH", path_with(planted))
    monkeypatch.chdir(repo / "src")
    assert find_tool("gitleaks", repo / "src") is None


def test_cleanup_never_follows_a_symlinked_output_folder(tmp_path, monkeypatch):
    project = tmp_path / "p"
    project.mkdir()
    victim = tmp_path / "victim"
    (victim / "sessions").mkdir(parents=True)
    (victim / "sessions" / "keep.json").write_text("{}")
    symlink(project / "code-police-out", victim, directory=True)
    assert real_subdir(project, "code-police-out", "sessions") is None
    monkeypatch.chdir(project)
    cli.main(["stop"])
    assert (victim / "sessions" / "keep.json").exists()


def test_symlinked_graph_folder_is_refused(tmp_path, monkeypatch):
    from code_police.graph import ensure_graph

    project = tmp_path / "p"
    project.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    symlink(project / "graphify-out", outside, directory=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "graphify"
    fake_tool(fake, "")
    monkeypatch.setenv("PATH", path_with(bin_dir))
    assert ensure_graph(project) == "failed"
    assert not any(outside.iterdir())


def test_copy_never_carries_secrets_through_links_or_secret_files(tmp_path, monkeypatch):
    from code_police.sandbox import make_sandbox, manifest

    project = tmp_path / "p"
    (project / "config").mkdir(parents=True)
    (project / "config" / "production.env").write_text("STRIPE_SECRET_KEY=sk_live_REAL\n")
    symlink(project / ".env", "config/production.env")
    (project / "instance").mkdir()
    symlink(project / "uploads_link", project / "instance", directory=True)  # absolute link into the real project
    (project / "prod.env").write_text("X=1\n")
    (project / "config" / "secrets.yml").write_text("key: abc\n")
    (project / "settings.ini").write_text("[db]\nurl = postgres://app:Pr0dPass@db.internal/app\n")
    (project / "app.py").write_text("print('hi')\n")
    (project / "dist").mkdir()
    (project / "dist" / "bundle.js").write_text("x")
    monkeypatch.chdir(project)
    copy = make_sandbox(project)
    names = {p.relative_to(copy).as_posix() for p in copy.rglob("*")}
    assert "app.py" in names and ".env" not in names and "prod.env" not in names
    assert "config/secrets.yml" not in names and "settings.ini" not in names
    link = copy / "uploads_link"
    assert link.is_symlink() and link.resolve() == (copy / "instance").resolve()  # points into the copy
    info = manifest(copy)
    assert "dist" in info["not_copied"] and {".env", "prod.env", "settings.ini"} <= set(info["private"])


def test_commands_cannot_point_at_the_real_project(tmp_path):
    import pytest

    from code_police.appserver import ServiceError, check_command

    project = tmp_path / "p"
    project.mkdir()
    check_command([str(project / ".venv" / "bin" / "flask"), "run"], {}, project)  # the interpreter is fine
    for command, env in (([str(project / ".venv/bin/python"), str(project / "seed.py")], {}),
                         (["python", "seed.py"], {"DB": f"sqlite:///{project}/instance/app.db"}),
                         (["sh", "-c", "flask run --debug"], {}), (["node", "--inspect", "s.js"], {})):
        with pytest.raises(ServiceError):
            check_command(command, env, project)


def test_evidence_numbering_goes_past_9999_and_cookie_jars_are_private(tmp_path):
    import stat as stat_module

    from code_police import probe

    folder = tmp_path / "code-police-out" / "evidence"
    folder.mkdir(parents=True)
    (folder / "9999-H1.json").write_text("{}")
    (folder / "10000-H1.json").write_text("{}")
    assert probe._next_evidence(tmp_path, "H2").name == "10001-H2.json"  # no endless loop on 10000

    jar = tmp_path / "code-police-out" / "sessions" / "alice.json"
    jar.parent.mkdir(parents=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    symlink(jar, victim)
    from code_police.paths import atomic_write

    atomic_write(jar, '{"session": "x"}', mode=0o600)  # what probe.py now does
    assert victim.read_text() == "keep" and not jar.is_symlink()
    if sys.platform != "win32":  # Windows protects files with ACLs, not mode bits
        assert stat_module.S_IMODE(jar.stat().st_mode) == 0o600


def test_odd_files_and_options_never_crash(tmp_path, monkeypatch, capsys):
    import json as json_module

    from code_police.stack import detect

    (tmp_path / "package.json").write_text("[]")
    if hasattr(os, "mkfifo"):  # Windows has no FIFOs
        os.mkfifo(tmp_path / "requirements.txt")  # would hang a plain read
    st = detect(tmp_path)
    assert st.frameworks == []
    monkeypatch.chdir(tmp_path)
    assert cli.main(["stack", "--json"]) == 0
    assert json_module.loads(capsys.readouterr().out)["frameworks"] == []
    assert cli.main(["checks", "--id", "ZZ9"]) == 2 and "Ids sin búsqueda" in capsys.readouterr().err
    for args in (["checks", "--max", "-1"], ["scan", "--limit", "-1"], ["plan", "--budget", "0"]):
        try:
            cli.main(args)
            raise AssertionError(f"{args} should be refused")
        except SystemExit as exc:
            assert exc.code == 2


def test_ctrl_c_is_a_message_not_a_traceback(monkeypatch, capsys):
    def interrupted(args):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_cmd_paths", interrupted)
    parser = cli.build_parser
    monkeypatch.setattr(cli, "build_parser", lambda: _with(parser(), "paths", interrupted))
    assert cli.main(["paths"]) == 130 and "Interrumpido" in capsys.readouterr().err


def _with(parser, command, func):
    for action in parser._subparsers._group_actions:
        action.choices[command].set_defaults(func=func)
    return parser


def test_corrupt_sqlite_file_is_a_clear_error(tmp_path):
    import pytest

    from code_police.sqlitedb import DbError, _check_not_locked

    bad = tmp_path / "bad.db"
    bad.write_bytes(b"SQLite format 3\x00" + b"garbage" * 200)
    with pytest.raises(DbError, match="no es una base de datos SQLite válida"):
        _check_not_locked(bad)


def test_read_regular_can_return_the_end_of_a_long_file(tmp_path):
    from code_police.paths import read_regular

    log = tmp_path / "app.log"
    log.write_bytes(b"x" * 1000 + b"final line\n")
    assert read_regular(log, 11, tail=True) == b"final line\n"  # error messages show how the app ended
    assert read_regular(log, 4) == b"xxxx"
    assert read_regular(log, 5000, tail=True) == log.read_bytes()


def test_commands_may_use_a_virtualenv_with_any_name(tmp_path):
    import pytest

    from code_police.appserver import ServiceError, check_command

    project = tmp_path / "p"
    venv = project / ".venv-3.12"
    venv.mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    check_command([str(venv / "bin" / "python"), "app.py"], {}, project)  # the interpreter, not the code
    (project / "config").mkdir()
    with pytest.raises(ServiceError):
        check_command([str(project / "config" / "bin" / "python")], {}, project)  # not a virtualenv


def test_scanner_errors_are_masked_and_on_one_line():
    from code_police.scan import _tail

    fake = "abcd1234" + "efgh5678ijkl"  # assembled: secret scanners must not flag the test
    out = _tail(f"Error en config.py:\n  API_TOKEN = '{fake}'\n")
    assert "efgh5678" not in out and "\n" not in out and "config.py" in out


def test_paths_inside_the_project_are_recognised_whatever_the_case(tmp_path):
    from pathlib import Path

    from code_police.paths import is_inside

    root = tmp_path / "Repo"
    assert is_inside(root / "sub", root) and is_inside(root, root)
    assert not is_inside(tmp_path / "Repo2", root)
    if sys.platform in ("darwin", "win32"):  # case-insensitive file systems: same folder
        assert is_inside(Path(str(root / "sub").upper()), root)


@pytest.mark.skipif(sys.platform not in ("darwin", "win32"), reason="case-insensitive file systems only")
def test_commands_cannot_reach_the_real_project_by_changing_case(tmp_path):
    from code_police.appserver import ServiceError, check_command

    project = tmp_path / "Proyecto"
    project.mkdir()
    with pytest.raises(ServiceError):
        check_command([str(project / "app.db").upper()], {}, project)


def test_windows_tools_are_only_exe_or_com(tmp_path, monkeypatch):
    from code_police import paths

    batch = tmp_path / "gitleaks.bat"
    batch.write_text("@echo off\n")
    batch.chmod(0o755)
    monkeypatch.setattr(paths.sys, "platform", "win32")
    assert paths._executable(tmp_path, "gitleaks") is None  # a .bat runs through cmd.exe: never a tool
    exe = tmp_path / "gitleaks.exe"
    exe.write_text("")
    exe.chmod(0o755)
    assert paths._executable(tmp_path, "gitleaks") == str(exe)


def _refuse_symlinks(monkeypatch):
    from pathlib import Path

    def refuse(self, *args, **kwargs):
        raise OSError(1314, "A required privilege is not held by the client")  # Windows without developer mode

    monkeypatch.setattr(Path, "symlink_to", refuse)


def test_copy_without_symlink_permission_copies_internal_links(tmp_path, monkeypatch):
    from code_police.sandbox import make_sandbox, manifest

    project = tmp_path / "p"
    (project / "config").mkdir(parents=True)
    (project / "config" / "app.toml").write_text("name = 'demo'\n")
    symlink(project / "settings.toml", "config/app.toml")
    _refuse_symlinks(monkeypatch)
    copy = make_sandbox(project)
    assert (copy / "settings.toml").read_text() == "name = 'demo'\n" and not (copy / "settings.toml").is_symlink()
    assert manifest(copy)["links_copied"] == ["settings.toml"]


def test_copy_without_symlink_permission_never_touches_the_project_dependencies(tmp_path, monkeypatch):
    from code_police.sandbox import make_sandbox, manifest

    project = tmp_path / "p"
    (project / "node_modules" / "lib").mkdir(parents=True)
    (project / "node_modules" / "lib" / "index.js").write_text("module.exports = 1\n")
    _refuse_symlinks(monkeypatch)
    copy = make_sandbox(project)
    if sys.platform == "win32":
        assert (copy / "node_modules" / "lib" / "index.js").exists()  # a junction to the real folder
    else:
        assert "node_modules" in manifest(copy)["not_copied"]  # the agent installs them in the copy
    make_sandbox(project)  # rebuilding deletes the old copy, junction included, never what it points to
    assert (project / "node_modules" / "lib" / "index.js").read_text() == "module.exports = 1\n"


def test_system_block_profile_allows_only_the_test_ports_and_run_folder(tmp_path):
    from code_police import netblock

    text = netblock.profile([5000, 54322, 5000], tmp_path / 'run "x"')
    assert '(remote ip "localhost:5000")' in text and '(remote ip "localhost:54322")' in text
    assert "localhost:*" not in text and text.count("localhost:5000") == 1
    assert '\\"x\\"' in text  # a quote in the folder name cannot end the string early
    assert "allow network-outbound" not in netblock.profile()  # the scanners: nothing at all


def test_evidence_left_unmasked_by_an_interrupted_request_is_masked_later(tmp_path):
    import json as json_module

    from code_police import evidence

    folder = tmp_path / "code-police-out" / "evidence"
    folder.mkdir(parents=True)
    raw = {"request": {"headers": {"Cookie": "session=abc123secret", "X-CSRF-Token": "tok-999"},
                       "body": "password=Hunter2"},
           "response": {"status": 200, "headers": {"Set-Cookie": "session=new456secret; HttpOnly"}, "body": "ok",
                        "set_cookies": ["session=new456secret; HttpOnly"]}}
    (folder / "0001-H1.json").write_text(json_module.dumps(raw, indent=2))  # as `http` writes it, before masking
    assert evidence.harden_pending(tmp_path) == 1
    text = (folder / "0001-H1.json").read_text()
    for secret in ("abc123secret", "tok-999", "Hunter2", "new456secret"):
        assert secret not in text
    assert evidence.harden_pending(tmp_path) == 0  # already masked: left alone
