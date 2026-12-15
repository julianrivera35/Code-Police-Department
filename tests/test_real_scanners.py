"""End to end with the real scanners: `update`, then a scan of a small vulnerable project.

The CI job `escaneres-reales` installs Semgrep, Gitleaks, Trivy and OSV-Scanner on Linux, macOS and Windows and
runs this file with CODE_POLICE_REAL_SCANNERS=1. Elsewhere it is skipped: `update` downloads scanner data.
"""

import json
import os
import shutil

import pytest

from code_police import cli, offline

pytestmark = pytest.mark.skipif(os.environ.get("CODE_POLICE_REAL_SCANNERS") != "1",
                                reason="needs the real scanners and the network for `update` (CI job escaneres-reales)")

APP = '''import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/buscar")
def buscar():
    db = sqlite3.connect("app.db")
    return str(db.execute("SELECT * FROM cursos WHERE nombre = '" + request.args["q"] + "'").fetchall())


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)


if __name__ == "__main__":
    app.run(debug=True)
'''


def test_real_scanners_find_what_they_should(tmp_path, monkeypatch, capsys):
    project = tmp_path / "vulnerable"
    project.mkdir()
    (project / "app.py").write_text(APP)
    token = "ghp_" + "x7Kq2mVb9TzR4nWc8YpL3dFh6JsA1gEu5oNi"  # assembled: never a token-shaped string in the repo
    (project / "config.py").write_text(f'GITHUB_TOKEN = "{token}"\n')
    (project / "requirements.txt").write_text("flask==2.0.0\nrequests==2.19.0\n")
    (project / "Dockerfile").write_text("FROM python:3.12\nCOPY . /app\nCMD python /app/app.py\n")
    monkeypatch.chdir(project)
    shutil.rmtree(offline.data_dir())  # the fake data the other tests use
    assert cli.main(["update"]) == 0
    downloaded = capsys.readouterr().out
    with capsys.disabled():  # shown in the CI log, kept out of the scan's output
        print(downloaded)

    assert cli.main(["scan", "--json", "--limit", "200"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {name: run["status"] for name, run in data["tools"].items()} == {
        "Gitleaks": "ok", "Semgrep": "ok", "Trivy": "ok", "OSV-Scanner": "ok"}, data["tools"]
    by_tool: dict[str, list[dict]] = {}
    for finding in data["findings"]:
        by_tool.setdefault(finding["tool"], []).append(finding)
    assert any(f["kind"] == "secret" and f.get("file") == "config.py" for f in by_tool.get("gitleaks", [])), by_tool
    assert any(f.get("file") == "app.py" for f in by_tool.get("semgrep", [])), by_tool
    assert any(f["kind"] == "config" for f in by_tool.get("trivy", [])), by_tool
    assert any(f.get("package", "").lower() == "flask" for f in by_tool.get("osv-scanner", [])), by_tool
