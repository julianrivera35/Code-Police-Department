"""A reviewed repository is untrusted: it must not run code or steer the tool's file writes."""

import os
import subprocess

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
    tool.write_text("#!/bin/sh\ntouch pwned\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{planted}:/usr/bin:/bin")
    monkeypatch.chdir(repo / "src")
    assert find_tool("gitleaks", repo / "src") is None


def test_cleanup_never_follows_a_symlinked_output_folder(tmp_path, monkeypatch):
    project = tmp_path / "p"
    project.mkdir()
    victim = tmp_path / "victim"
    (victim / "sessions").mkdir(parents=True)
    (victim / "sessions" / "keep.json").write_text("{}")
    os.symlink(victim, project / "code-police-out")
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
    os.symlink(outside, project / "graphify-out")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "graphify"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    assert ensure_graph(project) == "failed"
    assert not any(outside.iterdir())


def test_copy_never_carries_secrets_through_links_or_secret_files(tmp_path, monkeypatch):
    from code_police.sandbox import make_sandbox, manifest

    project = tmp_path / "p"
    (project / "config").mkdir(parents=True)
    (project / "config" / "production.env").write_text("STRIPE_SECRET_KEY=sk_live_REAL\n")
    os.symlink("config/production.env", project / ".env")
    (project / "instance").mkdir()
    os.symlink(project / "instance", project / "uploads_link")  # absolute link into the real project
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
    os.symlink(victim, jar)
    from code_police.paths import atomic_write

    atomic_write(jar, '{"session": "x"}', mode=0o600)  # what probe.py now does
    assert victim.read_text() == "keep" and not jar.is_symlink()
    assert stat_module.S_IMODE(jar.stat().st_mode) == 0o600


def test_odd_files_and_options_never_crash(tmp_path, monkeypatch, capsys):
    import json as json_module

    from code_police.stack import detect

    (tmp_path / "package.json").write_text("[]")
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
