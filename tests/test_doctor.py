import json

from oscompat import fake_tool, system_path

from code_police import cli, doctor
from code_police.doctor import Tool, check_tools


def _fake_tool(directory, name, output):
    return fake_tool(directory / name, f"print({output!r})\n")


def test_check_tools_reports_found_and_missing(tmp_path, monkeypatch):
    made = _fake_tool(tmp_path, "faketool", "faketool version 1.2.3")
    monkeypatch.setenv("PATH", str(tmp_path))
    tools = (
        Tool("Fake", "faketool", "x", ("rapido",), "brew install fake", "other"),
        Tool("Missing", "definitely-not-installed-xyz", "y", ("rapido",), "brew install m", "other"),
    )

    found, missing = check_tools(tools)

    assert found.found and found.version == "1.2.3"
    assert found.path == str(made)
    assert not missing.found and missing.version is None and missing.path is None


def test_doctor_json_is_valid(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["doctor", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    names = {t["name"] for t in data["tools"]}
    assert {"graphify", "Semgrep", "Gitleaks", "OSV-Scanner", "Trivy", "Docker", "Nuclei"} <= names
    assert all(t["found"] is False for t in data["tools"])


def test_doctor_text_lists_install_hints(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    for tool in doctor.TOOLS:
        assert tool.name in out
        assert tool.credit and tool.credit in out  # author, license and link of every tool Code Police uses
    assert "Ninguna es obligatoria" in out


def test_find_tool_also_looks_in_the_user_tool_folder(tmp_path, monkeypatch):
    from code_police.paths import find_tool

    home = tmp_path / "home"
    tool = home / ".local" / "bin" / "graphify"
    tool.parent.mkdir(parents=True)
    tool = fake_tool(tool, "")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # the home folder on Windows
    monkeypatch.setenv("PATH", system_path())
    assert find_tool("graphify") == str(tool.resolve())
    assert find_tool("graphify", project=home) is None  # never a tool inside the reviewed project


def _blocked(*args, **kwargs):
    error = PermissionError(13, "Acceso denegado")
    error.winerror = 5  # what Windows answers when its protection does not let the program open
    raise error


def test_a_tool_the_computer_blocks_says_who_can_allow_it(tmp_path, monkeypatch, capsys):
    _fake_tool(tmp_path, "semgrep", "semgrep 1.90.0")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(doctor.subprocess, "run", _blocked)
    status = check_tools((Tool("Semgrep", "semgrep", "x", ("rapido",), "brew", "pipx"),))[0]
    assert status.found and status.blocked and status.version is None

    monkeypatch.setattr(doctor, "TOOLS", (Tool("Semgrep", "semgrep", "x", ("rapido",), "brew", "pipx"),))
    monkeypatch.setattr(cli, "check_tools", lambda: check_tools(doctor.TOOLS))
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "Semgrep: está instalado, pero Windows no deja abrirlo" in out and "quien la administra" in out


def test_a_scanner_the_computer_blocks_is_reported_with_the_same_advice(tmp_path, monkeypatch):
    from code_police import scan

    bin_dir, project = tmp_path / "bin", tmp_path / "proyecto"
    bin_dir.mkdir()
    project.mkdir()
    _fake_tool(bin_dir, "gitleaks", "gitleaks 8.21.2")
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setattr(scan.subprocess, "run", _blocked)
    run = scan.run_scan(project, only={"gitleaks"}).tools["Gitleaks"]
    assert run.status == "failed" and run.error == doctor.BLOCKED_ADVICE


def test_a_blocked_code_police_command_points_to_its_python(tmp_path, monkeypatch, capsys):
    _fake_tool(tmp_path, "code-police", "code-police 0.1.0")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert not doctor.launcher_blocked()
    monkeypatch.setattr(doctor.subprocess, "run", _blocked)
    assert doctor.launcher_blocked()
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "! code-police: Windows no deja abrir el comando" in out and " -I -m code_police COMANDO" in out
    assert cli.main(["doctor", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["launcher_blocked"] is True
