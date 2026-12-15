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
